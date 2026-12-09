use std::net::SocketAddr;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
use agenttomo_box::cli::{FilePreviewArgs, HttpArgs, RootfsArgs};
use agenttomo_core::proxy::outbound::Proxy;
use clap::Parser;

pub const DEFAULT_PLAYGROUND_IMAGE: &str = "agenttomo-playground:24.04";

#[derive(Parser)]
#[command(
    name = "agenttomo-playground",
    about = "Open a Docker terminal and live traces in a web browser"
)]
pub struct PlaygroundArgs {
    /// Read host settings from FILE (config.json in the working directory when omitted)
    #[arg(short = 'c', long = "config", value_name = "FILE", num_args = 0..=1, default_missing_value = "config.json")]
    pub config: Option<PathBuf>,
    /// Path to the agenttomo-box executable mounted inside containers (or set AGENTTOMO_BOX_BIN)
    #[arg(long = "box-bin", value_name = "PATH")]
    pub box_bin: Option<PathBuf>,
    /// HTTP CONNECT upstream for sandbox egress (default: direct; host loopback is bridged)
    #[arg(long, value_name = "URL", overrides_with = "no_proxy")]
    pub proxy: Option<Proxy>,
    /// Disable sandbox upstream proxy, overriding config.json
    #[arg(long, overrides_with = "proxy")]
    pub no_proxy: bool,
    /// HTTP address (default: 127.0.0.1:8080)
    #[arg(long)]
    pub listen: Option<SocketAddr>,
    #[arg(long, help = format!("Local Docker image (default: {DEFAULT_PLAYGROUND_IMAGE})"))]
    pub image: Option<String>,
    /// Maximum tmpfs size for diagnostics, agent state and IPC, in MiB
    #[arg(long, default_value_t = 512, value_parser = clap::value_parser!(u32).range(1..))]
    pub session_tmpfs_size_mib: u32,
    #[cfg(target_os = "linux")]
    #[command(flatten)]
    pub file_preview: FilePreviewArgs,
    #[cfg(target_os = "linux")]
    #[command(flatten)]
    pub http: HttpArgs,
    #[cfg(target_os = "linux")]
    #[command(flatten)]
    pub rootfs: RootfsArgs,
    #[cfg(not(target_os = "linux"))]
    /// Capture HTTP/1.1 bodies and decrypt TLS using an OverlayFS-injected task CA (Linux host only)
    #[arg(long = "capture-http")]
    pub capture_http: bool,
}

impl PlaygroundArgs {
    pub(crate) fn capture_http_flag(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.http.enabled
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.capture_http
        }
    }
}
