//! Pure-JSON sample loader (`pack.json` + `<sample_id>.json`) and path selector resolver.
//!
//! Security boundaries enforced here:
//! - Rejects `..` path traversal segments and symlink escapes.
//! - Caps individual JSON files at [`MAX_SAMPLE_FILE_BYTES`] (1 MiB) using streaming `Read::take`.
//! - Enforces Fail-Closed validation (`pack.id == dir_name`, `sample.id == file_stem`,
//!   unique `<pack_id>/<sample_id>`, missing selector or empty pack errors out).

use std::{
    collections::HashSet,
    fmt,
    fs,
    io,
    path::{Component, Path, PathBuf},
};

use super::{
    GraderSpec, Sample, SamplePackMeta,
    validate::{
        ValidationError, is_kebab_case, resolve_effective_graders, validate_pack_meta,
        validate_sample,
    },
};

pub use crate::limits::MAX_SAMPLE_FILE_BYTES;

/// Validated sample loaded from disk with resolved effective graders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedSample {
    pub pack_id: String,
    pub sample: Sample,
    pub effective_graders: Vec<GraderSpec>,
    pub source_path: PathBuf,
}

impl LoadedSample {
    pub fn qualified_id(&self) -> String {
        format!("{}/{}", self.pack_id, self.sample.id)
    }
}

#[derive(Debug)]
pub enum LoadError {
    Io {
        path: PathBuf,
        source: io::Error,
    },
    TooLarge {
        path: PathBuf,
        limit_bytes: u64,
    },
    Security {
        path: PathBuf,
        message: String,
    },
    Parse {
        path: PathBuf,
        line: usize,
        column: usize,
        message: String,
    },
    Validation {
        path: PathBuf,
        errors: Vec<ValidationError>,
    },
    Selector {
        selector: String,
        message: String,
    },
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "failed reading {}: {source}", path.display())
            }
            Self::TooLarge { path, limit_bytes } => write!(
                f,
                "sample file {} exceeds maximum size limit of {limit_bytes} bytes",
                path.display()
            ),
            Self::Security { path, message } => {
                write!(f, "security violation at {}: {message}", path.display())
            }
            Self::Parse {
                path,
                line,
                column,
                message,
            } => write!(
                f,
                "invalid JSON in {} at line {line}, column {column}: {message}",
                path.display()
            ),
            Self::Validation { path, errors } => {
                let joined: Vec<String> = errors.iter().map(ToString::to_string).collect();
                write!(
                    f,
                    "sample validation failed for {}: {}",
                    path.display(),
                    joined.join("; ")
                )
            }
            Self::Selector { selector, message } => {
                write!(f, "invalid sample selector `{selector}`: {message}")
            }
        }
    }
}

impl std::error::Error for LoadError {}

/// Load and validate `pack.json` inside `pack_dir`.
pub fn load_pack_meta(pack_dir: &Path) -> Result<SamplePackMeta, LoadError> {
    reject_symlink(pack_dir)?;
    let dir_name = pack_dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| LoadError::Security {
            path: pack_dir.to_path_buf(),
            message: "pack directory path must end with a valid UTF-8 directory name".to_owned(),
        })?;
    let pack_json = pack_dir.join("pack.json");
    let bytes = read_bounded_non_symlink(&pack_json)?;
    let meta: SamplePackMeta = serde_json::from_slice(&bytes).map_err(|err| LoadError::Parse {
        path: pack_json.clone(),
        line: err.line(),
        column: err.column(),
        message: err.to_string(),
    })?;
    validate_pack_meta(&meta).map_err(|errors| LoadError::Validation {
        path: pack_json.clone(),
        errors,
    })?;
    if meta.id != dir_name {
        return Err(LoadError::Validation {
            path: pack_json,
            errors: vec![ValidationError::new(
                "id",
                format!(
                    "pack id `{}` must match directory name `{dir_name}`",
                    meta.id
                ),
            )],
        });
    }
    Ok(meta)
}

/// Load and validate a single `<sample_id>.json` file (applying sibling `pack.json`
/// `None`-only fallback graders when present).
pub fn load_sample_file(path: &Path) -> Result<LoadedSample, LoadError> {
    let parent = path.parent().ok_or_else(|| LoadError::Security {
        path: path.to_path_buf(),
        message: "sample file must have a parent directory".to_owned(),
    })?;
    let pack_json = parent.join("pack.json");
    let pack_meta = match fs::symlink_metadata(&pack_json) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(LoadError::Security {
                    path: pack_json,
                    message: "symlinked `pack.json` is forbidden".to_owned(),
                });
            }
            Some(load_pack_meta(parent)?)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(LoadError::Io {
                path: pack_json,
                source,
            });
        }
    };
    load_sample_with_pack(path, pack_meta.as_ref())
}

/// Load and validate every `<sample_id>.json` inside `pack_dir` (lexicographically sorted).
pub fn load_pack_dir(pack_dir: &Path) -> Result<Vec<LoadedSample>, LoadError> {
    let pack_meta = load_pack_meta(pack_dir)?;
    let entries = fs::read_dir(pack_dir).map_err(|source| LoadError::Io {
        path: pack_dir.to_path_buf(),
        source,
    })?;

    let mut sample_paths = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|source| LoadError::Io {
            path: pack_dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if name_str == "pack.json" || !name_str.ends_with(".json") {
            continue;
        }
        reject_symlink(&path)?;
        let meta = fs::symlink_metadata(&path).map_err(|source| LoadError::Io {
            path: path.clone(),
            source,
        })?;
        if meta.is_file() {
            sample_paths.push(path);
        }
    }
    sample_paths.sort();

    if sample_paths.is_empty() {
        return Err(LoadError::Validation {
            path: pack_dir.to_path_buf(),
            errors: vec![ValidationError::new(
                "pack",
                "pack directory contains no sample `.json` files",
            )],
        });
    }

    let mut seen_ids = HashSet::with_capacity(sample_paths.len());
    let mut loaded = Vec::with_capacity(sample_paths.len());
    for path in sample_paths {
        let item = load_sample_with_pack(&path, Some(&pack_meta))?;
        if !seen_ids.insert(item.sample.id.clone()) {
            return Err(LoadError::Validation {
                path,
                errors: vec![ValidationError::new(
                    "id",
                    format!(
                        "duplicate sample id `{}` in pack `{}`",
                        item.sample.id, pack_meta.id
                    ),
                )],
            });
        }
        loaded.push(item);
    }
    Ok(loaded)
}

/// Resolve path-based selectors (`{path_to_dataset}/*` and `{path_to_sample_file}`)
/// against `base_dir`, enforcing Fail-Closed validation, anti-traversal/symlink
/// guards, and order-preserving deduplication.
pub fn resolve_selectors(
    base_dir: &Path,
    selectors: &[String],
) -> Result<Vec<LoadedSample>, LoadError> {
    if selectors.is_empty() {
        return Err(LoadError::Selector {
            selector: String::new(),
            message: "selectors list must not be empty".to_owned(),
        });
    }

    let canonical_base = fs::canonicalize(base_dir).map_err(|source| LoadError::Io {
        path: base_dir.to_path_buf(),
        source,
    })?;

    let mut results = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut seen_qualified: HashSet<String> = HashSet::new();

    for raw in selectors {
        let selector = raw.trim();
        if selector.is_empty() || selector.contains('\0') {
            return Err(LoadError::Selector {
                selector: raw.clone(),
                message: "selector must be non-empty and contain no NUL bytes".to_owned(),
            });
        }

        let batch = if let Some(dir_part) = selector.strip_suffix("/*") {
            if dir_part.is_empty() || dir_part.contains('*') {
                return Err(LoadError::Selector {
                    selector: raw.clone(),
                    message: "wildcard selector must have form `<path_to_dataset>/*`".to_owned(),
                });
            }
            let target_dir = resolve_safe_path(&canonical_base, dir_part, raw)?;
            if !target_dir.is_dir() {
                return Err(LoadError::Selector {
                    selector: raw.clone(),
                    message: format!(
                        "dataset directory `{}` does not exist",
                        target_dir.display()
                    ),
                });
            }
            load_pack_dir(&target_dir)?
        } else {
            if selector.contains('*') {
                return Err(LoadError::Selector {
                    selector: raw.clone(),
                    message: "only trailing `/*` dataset wildcard is supported".to_owned(),
                });
            }
            if !selector.ends_with(".json") {
                return Err(LoadError::Selector {
                    selector: raw.clone(),
                    message:
                        "single sample selector must point to a `.json` file (or use `<dataset>/*`)"
                            .to_owned(),
                });
            }
            let target_file = resolve_safe_path(&canonical_base, selector, raw)?;
            if !target_file.is_file() {
                return Err(LoadError::Selector {
                    selector: raw.clone(),
                    message: format!("sample file `{}` does not exist", target_file.display()),
                });
            }
            vec![load_sample_file(&target_file)?]
        };

        for item in batch {
            if seen_paths.insert(item.source_path.clone()) {
                let qid = item.qualified_id();
                if !seen_qualified.insert(qid.clone()) {
                    return Err(LoadError::Validation {
                        path: item.source_path,
                        errors: vec![ValidationError::new(
                            "id",
                            format!("duplicate qualified sample id `{qid}` across selectors"),
                        )],
                    });
                }
                results.push(item);
            }
        }
    }

    if results.is_empty() {
        return Err(LoadError::Selector {
            selector: selectors.join(", "),
            message: "selectors matched zero samples".to_owned(),
        });
    }

    Ok(results)
}

fn load_sample_with_pack(
    path: &Path,
    pack_meta: Option<&SamplePackMeta>,
) -> Result<LoadedSample, LoadError> {
    let ext = path.extension().and_then(|e| e.to_str());
    if ext != Some("json") {
        return Err(LoadError::Security {
            path: path.to_path_buf(),
            message: "sample files must use `.json` extension".to_owned(),
        });
    }
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| LoadError::Security {
            path: path.to_path_buf(),
            message: "sample filename must be valid UTF-8".to_owned(),
        })?;
    if stem == "pack" {
        return Err(LoadError::Security {
            path: path.to_path_buf(),
            message: "`pack.json` is pack metadata, not a sample file".to_owned(),
        });
    }

    let bytes = read_bounded_non_symlink(path)?;
    let sample: Sample = serde_json::from_slice(&bytes).map_err(|err| LoadError::Parse {
        path: path.to_path_buf(),
        line: err.line(),
        column: err.column(),
        message: err.to_string(),
    })?;

    let fallback = pack_meta.and_then(|p| p.graders.as_deref());
    validate_sample(&sample, fallback).map_err(|errors| LoadError::Validation {
        path: path.to_path_buf(),
        errors,
    })?;

    if sample.id != stem {
        return Err(LoadError::Validation {
            path: path.to_path_buf(),
            errors: vec![ValidationError::new(
                "id",
                format!(
                    "sample id `{}` must match filename stem `{stem}`",
                    sample.id
                ),
            )],
        });
    }

    let effective_graders = resolve_effective_graders(&sample, pack_meta)
        .expect("validate_sample guarantees non-empty effective graders")
        .to_vec();
    let pack_id = match pack_meta {
        Some(meta) => meta.id.clone(),
        None => path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .filter(|name| is_kebab_case(name))
            .unwrap_or("standalone")
            .to_owned(),
    };
    let source_path = fs::canonicalize(path).map_err(|source| LoadError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    Ok(LoadedSample {
        pack_id,
        sample,
        effective_graders,
        source_path,
    })
}

fn resolve_safe_path(
    canonical_base: &Path,
    raw_path: &str,
    original_selector: &str,
) -> Result<PathBuf, LoadError> {
    let candidate = Path::new(raw_path);
    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(LoadError::Security {
                path: candidate.to_path_buf(),
                message: format!(
                    "parent directory traversal (`..`) is forbidden in selector `{original_selector}`"
                ),
            });
        }
    }

    if candidate.is_absolute() {
        let mut cur = PathBuf::new();
        for comp in candidate.components() {
            cur.push(comp);
            if matches!(comp, Component::RootDir | Component::Prefix(_)) {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
                && !is_macos_system_symlink(&cur)
            {
                return Err(LoadError::Security {
                    path: cur,
                    message: "symlinks are forbidden in sample paths".to_owned(),
                });
            }
        }
        reject_symlink(candidate)?;
        return Ok(candidate.to_path_buf());
    }

    // Walk every relative segment under `canonical_base` rejecting symlinks at each hop.
    let mut cur = canonical_base.to_path_buf();
    for comp in candidate.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(LoadError::Security {
                                path: cur,
                                message: "symlinks are forbidden in sample paths".to_owned(),
                            });
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        return Err(LoadError::Selector {
                            selector: original_selector.to_owned(),
                            message: format!("path `{}` does not exist", cur.display()),
                        });
                    }
                    Err(source) => return Err(LoadError::Io { path: cur, source }),
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(LoadError::Security {
                    path: candidate.to_path_buf(),
                    message: "illegal path component in relative selector".to_owned(),
                });
            }
        }
    }

    let resolved = fs::canonicalize(&cur).map_err(|source| LoadError::Io {
        path: cur.clone(),
        source,
    })?;
    if !resolved.starts_with(canonical_base) {
        return Err(LoadError::Security {
            path: resolved,
            message: "resolved path escapes base directory".to_owned(),
        });
    }
    Ok(resolved)
}

fn is_macos_system_symlink(path: &Path) -> bool {
    cfg!(target_os = "macos")
        && matches!(
            path.to_str(),
            Some("/tmp") | Some("/var") | Some("/etc")
        )
}

fn reject_symlink(path: &Path) -> Result<(), LoadError> {
    let meta = fs::symlink_metadata(path).map_err(|source| LoadError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(LoadError::Security {
            path: path.to_path_buf(),
            message: "symlinks are forbidden in sample paths".to_owned(),
        });
    }
    Ok(())
}

fn read_bounded_non_symlink(path: &Path) -> Result<Vec<u8>, LoadError> {
    reject_symlink(path)?;
    match crate::store::read_regular_bounded(path, MAX_SAMPLE_FILE_BYTES) {
        Ok(buf) => Ok(buf),
        Err(err) if err.kind() == io::ErrorKind::InvalidData => Err(LoadError::TooLarge {
            path: path.to_path_buf(),
            limit_bytes: MAX_SAMPLE_FILE_BYTES,
        }),
        Err(source) => Err(LoadError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}
