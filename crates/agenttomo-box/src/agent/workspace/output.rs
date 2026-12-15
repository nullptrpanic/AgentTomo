//! Bounded workspace events and traced child pipe ownership.

use crate::execution::protocol;
use agenttomo_core::workspace::WorkspaceEvent;
use std::{io, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    sync::mpsc,
    task::JoinHandle,
};

const STREAM_CHUNK_BYTES: usize = 8192;

pub(super) struct Output<W> {
    writer: W,
    events: mpsc::Sender<WorkspaceEvent>,
}

impl<W: AsyncWrite + Unpin> Output<W> {
    pub(super) fn new(writer: W) -> (Self, mpsc::Receiver<WorkspaceEvent>) {
        let (events, receiver) = mpsc::channel(128);
        (Self { writer, events }, receiver)
    }

    pub(super) fn sender(&self) -> mpsc::Sender<WorkspaceEvent> {
        self.events.clone()
    }

    pub(super) async fn write(&mut self, event: WorkspaceEvent) -> io::Result<()> {
        // This caller is also the only queue consumer. Never wait for it to make space.
        tokio::time::timeout(
            Duration::from_secs(5),
            protocol::send(&mut self.writer, &event),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "workspace event write timed out"))?
    }
}

pub(super) async fn drain_pipes(
    stdout: Option<JoinHandle<()>>,
    stderr: Option<JoinHandle<()>>,
    budget: Duration,
) {
    let deadline = tokio::time::Instant::now() + budget;
    for mut task in [stdout, stderr].into_iter().flatten() {
        if tokio::time::timeout_at(deadline, &mut task).await.is_err() {
            task.abort();
            let _ = task.await;
        }
    }
}

pub(super) async fn stream_pipe(
    mut input: impl AsyncRead + Unpin,
    handle_id: u64,
    is_stdout: bool,
    max_total: Option<usize>,
    events: mpsc::Sender<WorkspaceEvent>,
) {
    let mut buffer = [0; STREAM_CHUNK_BYTES];
    let mut sent = 0usize;
    while let Ok(count) = input.read(&mut buffer).await {
        if count == 0 {
            break;
        }
        let emit = match max_total {
            Some(limit) => {
                let allowed = limit.saturating_sub(sent);
                sent += count.min(allowed);
                count.min(allowed)
            }
            None => count,
        };
        if emit == 0 {
            continue;
        }
        let event = if is_stdout {
            WorkspaceEvent::ProcessStdout {
                handle_id,
                bytes: buffer[..emit].to_vec(),
            }
        } else {
            WorkspaceEvent::ProcessStderr {
                handle_id,
                bytes: buffer[..emit].to_vec(),
            }
        };
        if events.send(event).await.is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWriteExt, BufReader, duplex};

    #[tokio::test]
    async fn start_replies_bypass_saturated_output_before_the_first_child_bytes() {
        let (writer, reader) = duplex(4096);
        let (mut output, mut queue) = Output::new(writer);
        let mut wire = BufReader::new(reader);
        let tx = output.sender();
        while tx.capacity() > 0 {
            tx.try_send(WorkspaceEvent::ProcessStdout {
                handle_id: 1,
                bytes: vec![1],
            })
            .unwrap();
        }
        for notice in [
            WorkspaceEvent::ProcessStarted {
                handle_id: 2,
                pid: 7,
                loopback_port: None,
            },
            WorkspaceEvent::ProcessStartFailed {
                handle_id: 3,
                error: "unavailable".into(),
            },
        ] {
            let result =
                tokio::time::timeout(Duration::from_millis(200), output.write(notice)).await;
            assert!(
                matches!(result, Ok(Ok(()))),
                "start reply stalled behind the queue it must drain"
            );
        }
        assert!(matches!(
            protocol::receive(&mut wire).await.unwrap(),
            WorkspaceEvent::ProcessStarted { handle_id: 2, .. }
        ));
        assert!(matches!(
            protocol::receive(&mut wire).await.unwrap(),
            WorkspaceEvent::ProcessStartFailed { handle_id: 3, .. }
        ));
        while queue.try_recv().is_ok() {}
        stream_pipe(&b"first"[..], 2, true, None, tx).await;
        output.write(queue.recv().await.unwrap()).await.unwrap();
        assert!(
            matches!(protocol::receive(&mut wire).await.unwrap(), WorkspaceEvent::ProcessStdout { handle_id: 2, bytes } if bytes == b"first")
        );
    }

    #[tokio::test]
    async fn pipe_deadline_reaps_readers_even_if_a_descendant_keeps_both_writers() {
        let (mut stdout, out) = duplex(64);
        let (mut stderr, err) = duplex(64);
        let (tx, mut rx) = mpsc::channel(2);
        let out_task = tokio::spawn(stream_pipe(out, 7, true, None, tx.clone()));
        let err_task = tokio::spawn(stream_pipe(err, 7, false, None, tx));
        let handles = [out_task.abort_handle(), err_task.abort_handle()];
        drain_pipes(Some(out_task), Some(err_task), Duration::from_millis(20)).await;
        assert!(
            handles.iter().all(|handle| handle.is_finished()),
            "pipe reader escaped the drain deadline"
        );
        assert!(stdout.write_all(b"late").await.is_err());
        assert!(stderr.write_all(b"late").await.is_err());
        assert!(rx.recv().await.is_none());
    }
}
