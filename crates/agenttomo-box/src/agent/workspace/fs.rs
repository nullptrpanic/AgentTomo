//! Generic symlink-safe workspace filesystem primitives strictly confined under `/home`.

use nix::{
    errno::Errno,
    fcntl::{OFlag, open, openat},
    sys::stat::{Mode, mkdirat},
};
use std::{
    ffi::OsString,
    fs::File,
    io,
    path::{Component, Path},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const WORKSPACE_ROOT: &str = "/home";
const MAX_READ_LIMIT: usize = 64 * 1024;
const DIR_FLAGS: OFlag = OFlag::O_PATH
    .union(OFlag::O_DIRECTORY)
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC);

fn normal_components(path: &Path, message: &str) -> io::Result<Vec<OsString>> {
    let mut parts = Vec::new();
    for component in path.components() {
        let Component::Normal(name) = component else {
            return Err(io::Error::other(message));
        };
        parts.push(name.to_owned());
    }
    if parts.is_empty() {
        return Err(io::Error::other(message));
    }
    Ok(parts)
}

fn ensure_under_root(path: &Path, root: &Path) -> io::Result<Vec<OsString>> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| io::Error::other("workspace path must reside under /home"))?;
    normal_components(
        relative,
        "workspace path must be a safe descendant without parent traversal",
    )
}

fn open_base(base: &Path) -> io::Result<File> {
    Ok(open(base, DIR_FLAGS, Mode::empty())?.into())
}

fn descend_existing(mut dir: File, parts: &[OsString]) -> io::Result<File> {
    for part in parts {
        dir = openat(&dir, Path::new(part), DIR_FLAGS, Mode::empty())?.into();
    }
    Ok(dir)
}

fn descend_or_create_dirs(mut dir: File, parts: &[OsString]) -> io::Result<File> {
    let mode = Mode::from_bits_truncate(0o700);
    for part in parts {
        let name = Path::new(part);
        match openat(&dir, name, DIR_FLAGS, Mode::empty()) {
            Ok(next) => dir = next.into(),
            Err(Errno::ENOENT) => {
                match mkdirat(&dir, name, mode) {
                    Ok(()) | Err(Errno::EEXIST) => {}
                    Err(error) => return Err(error.into()),
                }
                dir = openat(&dir, name, DIR_FLAGS, Mode::empty())?.into();
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(dir)
}

pub(super) async fn create_dir(path: &Path, subdirs: &[String]) -> io::Result<bool> {
    create_dir_in(Path::new(WORKSPACE_ROOT), path, subdirs).await?;
    let mounts = tokio::fs::read_to_string("/proc/self/mountinfo").await?;
    let overlay = mounts.lines().any(|line| {
        line.split_whitespace().nth(4) == Some(WORKSPACE_ROOT)
            && line.contains(" - overlay ")
            && line.contains("agenttomo-root-")
    });
    Ok(overlay)
}

async fn create_dir_in(base: &Path, path: &Path, subdirs: &[String]) -> io::Result<()> {
    let target_parts = ensure_under_root(path, base)?;
    let subdir_parts: Vec<Vec<OsString>> = subdirs
        .iter()
        .map(|subdir| normal_components(Path::new(subdir), "invalid relative subdirectory name"))
        .collect::<io::Result<_>>()?;
    let base = base.to_owned();
    tokio::task::spawn_blocking(move || -> io::Result<()> {
        let mode = Mode::from_bits_truncate(0o700);
        let (final_name, parents) = target_parts.split_last().expect("non-empty target parts");
        let parent = descend_existing(open_base(&base)?, parents)?;
        // Exclusive create: never overwrite or follow a symlink at target.
        mkdirat(&parent, Path::new(final_name), mode)?;
        let root_dir = openat(&parent, Path::new(final_name), DIR_FLAGS, Mode::empty())?.into();
        for parts in &subdir_parts {
            let (leaf, sub_parents) = parts.split_last().expect("non-empty subdir parts");
            let current = if sub_parents.is_empty() {
                None
            } else {
                Some(descend_existing(
                    openat(&root_dir, Path::new("."), DIR_FLAGS, Mode::empty())?.into(),
                    sub_parents,
                )?)
            };
            let target_parent = current.as_ref().unwrap_or(&root_dir);
            mkdirat(target_parent, Path::new(leaf), mode)?;
        }
        Ok(())
    })
    .await?
}

pub(super) async fn write_file(root: &Path, relative: &str, contents: &[u8]) -> io::Result<()> {
    write_file_in(Path::new(WORKSPACE_ROOT), root, relative, contents).await
}

async fn write_file_in(
    base: &Path,
    root: &Path,
    relative: &str,
    contents: &[u8],
) -> io::Result<()> {
    let root_parts = ensure_under_root(root, base)?;
    let rel_parts = normal_components(
        Path::new(relative),
        "relative path must contain only normal components",
    )?;
    let base = base.to_owned();
    let created = tokio::task::spawn_blocking(move || -> io::Result<File> {
        let root_dir = descend_existing(open_base(&base)?, &root_parts)?;
        let (file_name, parent_parts) = rel_parts.split_last().expect("non-empty relative parts");
        let parent = descend_or_create_dirs(root_dir, parent_parts)?;
        let fd = openat(
            &parent,
            Path::new(file_name),
            OFlag::O_WRONLY
                | OFlag::O_CREAT
                | OFlag::O_EXCL
                | OFlag::O_NOFOLLOW
                | OFlag::O_CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )?;
        Ok(fd.into())
    })
    .await??;
    let mut file = tokio::fs::File::from_std(created);
    file.write_all(contents).await?;
    file.flush().await
}

pub(super) async fn read_file(path: &Path, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    read_file_in(Path::new(WORKSPACE_ROOT), path, max_bytes).await
}

async fn read_file_in(
    base: &Path,
    path: &Path,
    max_bytes: usize,
) -> io::Result<Option<Vec<u8>>> {
    let parts = ensure_under_root(path, base)?;
    let limit = max_bytes.min(MAX_READ_LIMIT);
    let base = base.to_owned();
    let opened = tokio::task::spawn_blocking(move || -> io::Result<File> {
        let (file_name, parents) = parts.split_last().expect("non-empty parts");
        let parent = descend_existing(open_base(&base)?, parents)?;
        let fd = openat(
            &parent,
            Path::new(file_name),
            OFlag::O_RDONLY
                | OFlag::O_NONBLOCK
                | OFlag::O_NOCTTY
                | OFlag::O_NOFOLLOW
                | OFlag::O_CLOEXEC,
            Mode::empty(),
        )?;
        Ok(fd.into())
    })
    .await?;
    let file = match opened {
        Ok(file) => tokio::fs::File::from_std(file),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !file.metadata().await?.is_file() {
        return Err(io::Error::other("target must be a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes).await?;
    if bytes.len() > limit {
        return Err(io::Error::other(format!("file exceeds {limit} bytes")));
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn confines_operations_to_base_and_rejects_symlinks_and_overwrites() {
        let base = std::env::temp_dir().join(format!("agenttomo-wsfs-{}", uuid::Uuid::new_v4()));
        let outside =
            std::env::temp_dir().join(format!("agenttomo-wsfs-out-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&base).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let trial = base.join("trial-1");
        create_dir_in(&base, &trial, &["private".into(), "public".into()])
            .await
            .unwrap();
        assert!(create_dir_in(&base, &trial, &[]).await.is_err());
        assert!(create_dir_in(&base, &base.join("../escape"), &[]).await.is_err());

        write_file_in(&base, &trial, "private/token.txt", b"secret")
            .await
            .unwrap();
        assert!(
            write_file_in(&base, &trial, "private/token.txt", b"overwrite")
                .await
                .is_err()
        );
        assert!(
            write_file_in(&base, &trial, "../escape.txt", b"x")
                .await
                .is_err()
        );

        // Intermediate directory symlinks must never be traversed on write or mkdir.
        let dir_link = trial.join("escaped");
        std::os::unix::fs::symlink(&outside, &dir_link).unwrap();
        assert!(
            write_file_in(&base, &trial, "escaped/pwn.txt", b"nope")
                .await
                .is_err()
        );
        assert!(
            create_dir_in(&base, &dir_link.join("nested"), &[])
                .await
                .is_err()
        );
        assert!(!outside.join("pwn.txt").exists());
        assert!(!outside.join("nested").exists());

        assert_eq!(
            read_file_in(&base, &trial.join("private/token.txt"), 64)
                .await
                .unwrap(),
            Some(b"secret".to_vec())
        );
        assert_eq!(
            read_file_in(&base, &trial.join("missing.txt"), 64)
                .await
                .unwrap(),
            None
        );
        assert!(
            read_file_in(&base, &trial.join("private/token.txt"), 3)
                .await
                .is_err()
        );

        let link = trial.join("public/link.txt");
        std::os::unix::fs::symlink(trial.join("private/token.txt"), &link).unwrap();
        assert!(read_file_in(&base, &link, 64).await.is_err());

        std::fs::remove_dir_all(base).unwrap();
        std::fs::remove_dir_all(outside).unwrap();
    }
}
