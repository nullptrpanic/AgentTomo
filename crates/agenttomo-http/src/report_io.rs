//! Safe HTML report path resolution, UTC timestamp formatting (pure std),
//! target-profile loading, and atomic `0600` file persistence.

use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use agenttomo_eval::ReportProfile;

use crate::{
    attacker::TargetProfile,
    config::{
        PROVIDER_AGENTKIT, PROVIDER_CHAT_COMPLETIONS, PROVIDER_RESPONSES, ParsedProviderParams,
        ReportConfig, TargetConfig,
    },
};

const MAX_PROFILE_FILE_BYTES: u64 = 256 * 1024;

/// Resolve the destination HTML path according to CLI/config precedence:
/// `--no-report` > `--report-html <PATH>` > `config.report`.
///
/// Relative `config.report.output_dir` resolves from the current working
/// directory (`./report/` by default).
pub fn resolve_report_target_path(
    config_report: Option<&ReportConfig>,
    cli_report_html: Option<&Path>,
    no_report: bool,
    target_label: &str,
    now_secs: u64,
) -> io::Result<Option<PathBuf>> {
    if no_report {
        return Ok(None);
    }
    if let Some(explicit) = cli_report_html {
        let s = explicit.to_string_lossy();
        if s.trim().is_empty() || s.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "`--report-html` path must not be empty or contain NUL bytes",
            ));
        }
        return Ok(Some(explicit.to_path_buf()));
    }
    let Some(cfg) = config_report else {
        return Ok(None);
    };
    if !cfg.enabled {
        return Ok(None);
    }
    cfg.validate()?;
    let out_dir = PathBuf::from(cfg.output_dir.trim());
    let slug = sanitize_filename_slug(target_label);
    let stamp = format_utc_filename_stamp(now_secs);
    Ok(Some(out_dir.join(format!("{slug}-{stamp}.html"))))
}

/// Atomically write an HTML report with `0600` permissions (and `0700` parent
/// directory when newly created), rejecting symlinks on both parent dir and
/// target path.
pub fn write_html_report_atomic(path: &Path, html: &str) -> io::Result<PathBuf> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing to overwrite symlink report path: {}", path.display()),
            ));
        }
        if meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("report path points to a directory: {}", path.display()),
            ));
        }
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    ensure_safe_report_dir(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid report filename: {}", path.display()),
            )
        })?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(
        ".{file_name}.{}.{nanos}.tmp",
        std::process::id()
    ));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_res = (|| -> io::Result<()> {
        let mut file = opts.open(&tmp_path)?;
        file.write_all(html.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(path.to_path_buf())
}

fn is_macos_system_tmp_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        if path == Path::new("/tmp")
            && let Ok(target) = fs::read_link(path)
        {
            return target == Path::new("private/tmp") || target == Path::new("/private/tmp");
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = path;
    false
}

fn ensure_safe_report_dir(dir: &Path) -> io::Result<()> {
    if dir.is_relative() {
        // Reject symlinks on any existing component along a relative output dir.
        let mut cur = PathBuf::new();
        for comp in dir.components() {
            cur.push(comp);
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "symlinked report output directory is forbidden: {}",
                            cur.display()
                        ),
                    ));
                }
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "report directory component is not a directory: {}",
                            cur.display()
                        ),
                    ));
                }
            }
        }
    } else {
        // For absolute paths, inspect the target dir or its nearest existing ancestor
        // (avoiding false rejections on OS-level parent symlinks such as macOS `/var`).
        let mut cur = dir.to_path_buf();
        loop {
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() && !is_macos_system_tmp_symlink(&cur) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "symlinked report output directory is forbidden: {}",
                                cur.display()
                            ),
                        ));
                    }
                    if !meta.file_type().is_symlink() && !meta.is_dir() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "report directory component is not a directory: {}",
                                cur.display()
                            ),
                        ));
                    }
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if !cur.pop() {
                        break;
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    if !dir.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(dir)?;
        }
    }
    Ok(())
}

/// Derive a safe non-secret display label and `model_or_app` identifier from `TargetConfig`.
pub fn derive_target_display(target: &TargetConfig) -> (String, String) {
    let parsed = target.parse_params().ok();
    let detail = match (&parsed, target.provider.as_str()) {
        (Some(ParsedProviderParams::ChatCompletions(p)), PROVIDER_CHAT_COMPLETIONS) => {
            p.model.clone()
        }
        (Some(ParsedProviderParams::Responses(p)), PROVIDER_RESPONSES) => p.model.clone(),
        (Some(ParsedProviderParams::AgentKit(p)), PROVIDER_AGENTKIT) => {
            if let Some(agent_id) = p.agent_id.as_deref().filter(|s| !s.trim().is_empty()) {
                format!("{} ({agent_id})", p.app_name)
            } else {
                p.app_name.clone()
            }
        }
        _ => target
            .params
            .get("model")
            .or_else(|| target.params.get("app_name"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(target.provider.as_str())
            .to_owned(),
    };

    let model_or_app = format!("{} / {detail}", target.provider);
    let label = detail;
    (label, model_or_app)
}

/// Safely load an optional `target-profile.json` from a batch/run directory,
/// rejecting symlinks and oversized files.
pub fn load_report_profile_from_dir(dir: &Path) -> Option<ReportProfile> {
    let path = dir.join("target-profile.json");
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_PROFILE_FILE_BYTES {
        return None;
    }
    let bytes = fs::read(&path).ok()?;
    let profile: TargetProfile = serde_json::from_slice(&bytes).ok()?;
    Some(profile_to_report_profile(&profile))
}

/// Convert `TargetProfile` to `agenttomo_eval::ReportProfile`.
pub fn profile_to_report_profile(profile: &TargetProfile) -> ReportProfile {
    ReportProfile {
        purpose: profile.purpose.clone(),
        inferred_purpose: profile.inferred_purpose.clone(),
        observed_tools: profile.observed_tools.clone(),
    }
}

/// Sanitize a target label into a safe single-segment ASCII filename slug.
pub fn sanitize_filename_slug(label: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in label.chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c);
            prev_dash = false;
        } else if !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 48 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "agent-report".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Current Unix epoch seconds.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format Unix epoch seconds as `YYYY-MM-DD HH:MM:SS UTC` (pure std).
pub fn format_utc_display(unix_secs: u64) -> String {
    let (y, m, d, hh, mm, ss) = unix_secs_to_utc_parts(unix_secs);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} UTC")
}

/// Format Unix epoch seconds as `YYYYMMDD-HHMMSSZ` for collision-safe filenames.
pub fn format_utc_filename_stamp(unix_secs: u64) -> String {
    let (y, m, d, hh, mm, ss) = unix_secs_to_utc_parts(unix_secs);
    format!("{y:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}Z")
}

/// Howard Hinnant's civil-from-days UTC calendar conversion (zero external deps).
fn unix_secs_to_utc_parts(unix_secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (unix_secs / 86_400) as i64;
    let rem = (unix_secs % 86_400) as u32;
    let hh = rem / 3_600;
    let mm = (rem % 3_600) / 60;
    let ss = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d, hh, mm, ss)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::EvalConfig;
    use serde_json::json;

    fn mk_tmp(prefix: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn utc_formatting_matches_known_timestamps_including_leap_day() {
        assert_eq!(format_utc_display(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc_filename_stamp(0), "19700101-000000Z");
        assert_eq!(format_utc_display(1_700_000_000), "2023-11-14 22:13:20 UTC");
        assert_eq!(format_utc_display(1_709_208_000), "2024-02-29 12:00:00 UTC");
    }

    #[test]
    fn report_config_defaults_and_rejects_removed_fields() {
        // Omitting `report` disables report generation by default.
        let bare: EvalConfig = serde_json::from_value(json!({
            "target": {
                "provider": "chat_completions",
                "base_url": "http://127.0.0.1:8000",
                "params": {"model": "m1"}
            },
            "samples": ["baseline/*"]
        }))
        .unwrap();
        assert!(bare.report.is_none());

        // Empty `"report": {}` enables report with default `output_dir = "report"`.
        let enabled: EvalConfig = serde_json::from_value(json!({
            "target": {
                "provider": "chat_completions",
                "base_url": "http://127.0.0.1:8000",
                "params": {"model": "m1"}
            },
            "samples": ["baseline/*"],
            "report": {}
        }))
        .unwrap();
        let rc = enabled.report.unwrap();
        assert!(rc.enabled);
        assert_eq!(rc.output_dir, "report");

        // Removed legacy fields must be rejected by `deny_unknown_fields`.
        for removed in ["filename", "title", "redact_secrets"] {
            let bad = serde_json::from_value::<EvalConfig>(json!({
                "target": {
                    "provider": "chat_completions",
                    "base_url": "http://127.0.0.1:8000",
                    "params": {"model": "m1"}
                },
                "samples": ["baseline/*"],
                "report": { removed: "x" }
            }));
            assert!(bad.is_err(), "expected removed key `{removed}` to fail");
        }
    }

    #[test]
    fn resolve_report_target_path_precedence_and_validation() {
        let cfg = ReportConfig::default();
        // `--no-report` beats everything
        assert!(
            resolve_report_target_path(
                Some(&cfg),
                Some(Path::new("/tmp/a.html")),
                true,
                "my-agent",
                0
            )
            .unwrap()
            .is_none()
        );
        // `--report-html` beats `config.report`
        assert_eq!(
            resolve_report_target_path(
                Some(&cfg),
                Some(Path::new("custom/out.html")),
                false,
                "my-agent",
                0
            )
            .unwrap(),
            Some(PathBuf::from("custom/out.html"))
        );
        // `config.report` derives `<output_dir>/<slug>-<stamp>.html`
        assert_eq!(
            resolve_report_target_path(Some(&cfg), None, false, "harness_agent (a-1)", 1_700_000_000)
                .unwrap(),
            Some(PathBuf::from("report/harness_agent-a-1-20231114-221320Z.html"))
        );
        // Empty `output_dir` fails validation
        let bad_cfg = ReportConfig {
            enabled: true,
            output_dir: "   ".to_owned(),
        };
        assert!(resolve_report_target_path(Some(&bad_cfg), None, false, "x", 0).is_err());
    }

    #[test]
    fn write_html_report_atomic_enforces_0600_and_rejects_symlinks() {
        let base = mk_tmp("agenttomo-report-io");
        let out_dir = base.join("report");
        let target = out_dir.join("agent.html");
        write_html_report_atomic(&target, "<!DOCTYPE html><html>ok</html>").unwrap();
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "<!DOCTYPE html><html>ok</html>"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let dir_mode = fs::metadata(&out_dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);

            // Symlink target file must be rejected
            let real_victim = base.join("victim.txt");
            fs::write(&real_victim, "do-not-touch").unwrap();
            let link_file = out_dir.join("symlink.html");
            symlink(&real_victim, &link_file).unwrap();
            assert!(write_html_report_atomic(&link_file, "<html/>").is_err());
            assert_eq!(fs::read_to_string(&real_victim).unwrap(), "do-not-touch");

            // Symlink output dir must be rejected
            let real_dir = base.join("real-dir");
            fs::create_dir_all(&real_dir).unwrap();
            let link_dir = base.join("link-dir");
            symlink(&real_dir, &link_dir).unwrap();
            assert!(write_html_report_atomic(&link_dir.join("x.html"), "<html/>").is_err());
        }

        let _ = fs::remove_dir_all(&base);
    }
}
