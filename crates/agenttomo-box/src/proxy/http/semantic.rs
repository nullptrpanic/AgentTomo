//! One non-blocking admission point for HTTP, SSE and WebSocket callbacks.
//! The single consumer writes complete batches in submission order.

use agenttomo_core::trajectory::{BoundModelEvent, EventContext, ModelEvent};
use std::{
    future::Future,
    io,
    mem::size_of,
    sync::{Arc, Mutex},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio_util::task::{TaskTracker, task_tracker::TaskTrackerToken};

pub(super) const MAX_BATCHES: usize = 1024;
const OVERLOAD: &str = "semantic capture queue overloaded, remaining semantic events unavailable";

enum Command<D> {
    Write(
        D,
        Vec<BoundModelEvent>,
        TaskTrackerToken,
        Option<OwnedSemaphorePermit>,
    ),
    Flush(oneshot::Sender<()>),
}

pub(super) struct Writer<D> {
    tx: mpsc::Sender<Command<D>>,
    bytes: Arc<Semaphore>,
    // The permit reserves one FIFO slot for the first loss marker. Taking it
    // also stops further admission, including misleading completion events.
    marker: Mutex<Option<mpsc::OwnedPermit<Command<D>>>>,
}

impl<D: Send + 'static> Writer<D> {
    pub(super) fn new<F>(
        capacity: usize,
        max_bytes: usize,
        mut write: impl FnMut(D, Vec<BoundModelEvent>) -> F + Send + 'static,
    ) -> Self
    where
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        let (tx, mut rx) = mpsc::channel(capacity + 1);
        let marker = tx
            .clone()
            .try_reserve_owned()
            .expect("new queue has capacity");
        tokio::spawn(async move {
            while let Some(command) = rx.recv().await {
                match command {
                    Command::Write(destination, events, _pending, _bytes) => {
                        // Hold both guards through the final send, even when
                        // the channel has already freed this batch's slot.
                        if write(destination, events).await.is_err() {
                            break;
                        }
                    }
                    Command::Flush(done) => {
                        let _ = done.send(());
                    }
                }
            }
        });
        Self {
            tx,
            bytes: Arc::new(Semaphore::new(max_bytes)),
            marker: Mutex::new(Some(marker)),
        }
    }

    pub(super) fn submit(
        &self,
        writes: &TaskTracker,
        destination: D,
        events: Vec<BoundModelEvent>,
    ) {
        if events.is_empty() || self.tx.is_closed() {
            return;
        }
        // Serialize admission only. Neither disk I/O nor downstream sends
        // may block the body poller, even when the consumer falls behind.
        let mut marker = self.marker.lock().unwrap();
        if marker.is_none() {
            return;
        }
        if let Ok(slot) = self.tx.try_reserve()
            && let Ok(weight) = u32::try_from(batch_bytes(&events, events.capacity()))
            && let Ok(bytes) = self.bytes.clone().try_acquire_many_owned(weight)
        {
            slot.send(Command::Write(
                destination,
                events,
                writes.token(),
                Some(bytes),
            ));
        } else if let Some(slot) = marker.take() {
            let context = events.into_iter().next().unwrap().context;
            let error = BoundModelEvent {
                context: EventContext {
                    scope: context.scope,
                    step_id: context.step_id,
                    step_kind: context.step_kind,
                    protocol: context.protocol,
                    ..Default::default()
                },
                event: ModelEvent::CaptureError {
                    response_id: None,
                    status_code: None,
                    error: OVERLOAD.into(),
                },
            };
            slot.send(Command::Write(
                destination,
                vec![error],
                writes.token(),
                None,
            ));
        }
    }

    pub(super) async fn flush(&self) -> io::Result<()> {
        let stopped = || io::Error::other("semantic event writer stopped before flush");
        let (done, wait) = oneshot::channel();
        self.tx
            .send(Command::Flush(done))
            .await
            .map_err(|_| stopped())?;
        wait.await.map_err(|_| stopped())?;
        if self.marker.lock().unwrap().is_none() {
            return Err(io::Error::other(OVERLOAD));
        }
        Ok(())
    }
}

fn batch_bytes(events: &[BoundModelEvent], capacity: usize) -> usize {
    let inline = capacity.saturating_mul(size_of::<BoundModelEvent>());
    events.iter().fold(inline, |total, bound| {
        total.saturating_add(agenttomo_core::store::model_event_heap_bytes(
            &bound.context,
            &bound.event,
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use agenttomo_core::trajectory::{EventContext, Scope};
    use std::time::Duration;
    use tokio::time::timeout;

    fn batch(id: u32, size: usize) -> Vec<BoundModelEvent> {
        vec![BoundModelEvent {
            context: EventContext::for_scope(Scope {
                session_id: "s".into(),
                task_id: format!("task-{id}"),
            }),
            event: ModelEvent::Reasoning {
                response_id: None,
                item_id: id.to_string(),
                text: "x".repeat(size),
            },
        }]
    }

    #[tokio::test]
    async fn slow_writer_preserves_order_and_holds_each_connections_shutdown_barrier() {
        let (tx, mut received) = mpsc::channel(1);
        let writer = Writer::new(8, 32 * 1024, move |id, events| {
            let tx = tx.clone();
            async move { tx.send((id, events)).await.map_err(io::Error::other) }
        });
        let connections = [TaskTracker::new(), TaskTracker::new()];
        for id in 0..8u32 {
            writer.submit(&connections[id as usize % 2], id, batch(id, 128));
        }
        for tracker in &connections {
            tracker.close();
        }
        tokio::task::yield_now().await;
        assert!(connections.iter().all(|tracker| !tracker.is_empty()));
        timeout(Duration::from_secs(2), async {
            for id in 0..8u32 {
                assert_eq!(received.recv().await.unwrap(), (id, batch(id, 128)));
            }
            for tracker in &connections {
                tracker.wait().await;
            }
            writer.flush().await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn overload_preserves_accepted_prefix_and_only_one_correlated_capture_error() {
        let tracker = TaskTracker::new();
        let (tx, mut rx) = mpsc::channel(1);
        let writer = Writer::new(3, 32 * 1024, move |id, events| {
            let tx = tx.clone();
            async move { tx.send((id, events)).await.map_err(io::Error::other) }
        });
        // Synchronous burst, no yield until all writes have been submitted.
        for id in 0..4096u32 {
            writer.submit(&tracker, id, batch(id, 128));
        }
        tracker.close();
        assert_eq!(tracker.len(), 4);
        timeout(Duration::from_secs(2), async {
            for id in 0..3u32 {
                assert_eq!(rx.recv().await.unwrap(), (id, batch(id, 128)));
            }
            let (id, marker) = rx.recv().await.unwrap();
            assert_eq!(id, 3);
            assert_eq!(marker.len(), 1);
            assert_eq!(marker[0].context.scope.as_ref().unwrap().task_id, "task-3");
            assert!(matches!(&marker[0].event, ModelEvent::CaptureError { error, .. } if error == OVERLOAD));
            tracker.wait().await;
            assert_eq!(writer.flush().await.unwrap_err().to_string(), OVERLOAD);
            assert!(rx.try_recv().is_err());
        }).await.unwrap();
    }

    #[tokio::test]
    async fn byte_limit_covers_single_large_batches_and_in_flight_data() {
        for first in [0, 3000] {
            let (tx, mut rx) = mpsc::channel(4);
            let gate = Arc::new(Semaphore::new(0));
            let blocked = gate.clone();
            let writer = Writer::new(8, 4096, move |id, events| {
                let tx = tx.clone();
                let gate = blocked.clone();
                async move {
                    let _permit = gate.acquire().await.unwrap();
                    tx.send((id, events)).await.map_err(io::Error::other)
                }
            });
            let tracker = TaskTracker::new();
            if first != 0 {
                writer.submit(&tracker, 0, batch(0, first));
                tokio::task::yield_now().await;
            }
            writer.submit(&tracker, 1, batch(1, if first == 0 { 5000 } else { 2000 }));
            gate.add_permits(1);
            assert_eq!(
                timeout(Duration::from_secs(2), writer.flush())
                    .await
                    .unwrap()
                    .unwrap_err()
                    .to_string(),
                OVERLOAD
            );
            if first != 0 {
                assert_eq!(rx.try_recv().unwrap(), (0, batch(0, first)));
            }
            let (id, marker) = rx.try_recv().unwrap();
            assert_eq!(id, 1);
            assert!(matches!(marker[0].event, ModelEvent::CaptureError { .. }));
        }
    }

    #[tokio::test]
    async fn structured_payloads_contribute_to_the_write_budget() {
        let (tx, mut rx) = mpsc::channel(1);
        let writer = Writer::new(8, 4096, move |(), events| {
            let tx = tx.clone();
            async move { tx.send(events).await.map_err(io::Error::other) }
        });
        let mut events = batch(0, 1);
        events[0].event = ModelEvent::Request {
            model: None,
            stream: None,
            parallel_tool_calls: None,
            generate: None,
            body: serde_json::json!({"messages": [{"content": "x".repeat(4096)}]}),
        };
        writer.submit(&TaskTracker::new(), (), events);
        assert_eq!(writer.flush().await.unwrap_err().to_string(), OVERLOAD);
        assert!(matches!(
            rx.try_recv().unwrap()[0].event,
            ModelEvent::CaptureError { .. }
        ));
    }

    #[tokio::test]
    async fn closed_output_releases_trackers_and_cannot_flush_as_success() {
        let tracker = TaskTracker::new();
        let writer = Writer::new(8, 4096, |(), _| async { Err(io::Error::other("closed")) });
        writer.submit(&tracker, (), batch(0, 128));
        writer.submit(&tracker, (), batch(1, 128));
        tracker.close();
        timeout(Duration::from_secs(2), tracker.wait())
            .await
            .unwrap();
        assert!(writer.flush().await.is_err());
    }
}
