//! `camazotz capture`: captura ao vivo de uma interface de rede para um `pcapng`, sem eBPF.

use std::fs::File;
use std::io::BufWriter;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use camazotz_capture::{DEFAULT_SNAPLEN, LIVE_ENABLED, LiveConfig, LiveError, capture_live};
use clap::Args;

use crate::error::CliError;

#[derive(Debug, Args)]
pub struct CaptureArgs {
    /// Network interface to capture (for example `eth0`, `lo`).
    #[arg(short, long, value_name = "IF")]
    pub interface: String,
    /// BPF filter in libpcap syntax (for example `tcp port 9000`). Without it the whole interface is captured.
    #[arg(long, value_name = "BPF")]
    pub filter: Option<String>,
    /// Where to write the capture (`pcapng`). An existing file is replaced.
    #[arg(short, long, value_name = "FILE")]
    pub output: PathBuf,
    /// Bytes kept per packet.
    #[arg(long, value_name = "BYTES", default_value_t = DEFAULT_SNAPLEN)]
    pub snaplen: u32,
    /// Promiscuous mode.
    #[arg(long)]
    pub promiscuous: bool,
    /// Stop after this many packets.
    #[arg(long, value_name = "N")]
    pub count: Option<u64>,
    /// Stop after this many seconds.
    #[arg(long, value_name = "SECONDS")]
    pub duration: Option<u64>,
}

pub async fn run(args: &CaptureArgs) -> Result<(), CliError> {
    // Sem a feature a mensagem vem antes de criar (e substituir) qualquer arquivo.
    if !LIVE_ENABLED {
        return Err(CliError::failure(LiveError::FeatureDisabled.to_string()));
    }
    let mut config = LiveConfig::new(args.interface.clone());
    config.filter.clone_from(&args.filter);
    config.snaplen = args.snaplen;
    config.promiscuous = args.promiscuous;
    config.max_packets = args.count;
    config.max_duration = args.duration.map(Duration::from_secs);
    config.validate().map_err(|err| CliError::usage(err.to_string()))?;

    let file = File::create(&args.output).map_err(|err| CliError::context(args.output.display(), err))?;
    let stop = Arc::new(AtomicBool::new(false));
    eprintln!(
        "capturing {} to {} (Ctrl-C to stop)",
        args.interface,
        args.output.display()
    );
    let worker = {
        let stop = Arc::clone(&stop);
        tokio::task::spawn_blocking(move || capture_live(&config, BufWriter::new(file), &stop))
    };
    let interrupt = {
        let stop = Arc::clone(&stop);
        tokio::spawn(async move {
            if let Err(err) = tokio::signal::ctrl_c().await {
                eprintln!("cannot wait for Ctrl-C ({err}); stopping");
            }
            stop.store(true, Ordering::Relaxed);
        })
    };
    let outcome = worker.await;
    interrupt.abort();
    let summary = outcome
        .map_err(|err| CliError::failure(format!("capture thread failed: {err}")))?
        .map_err(|err| CliError::failure(err.to_string()))?;
    println!("packets: {} ({} bytes)", summary.packets, summary.bytes);
    if let Some(dropped) = summary.dropped_by_kernel {
        println!("dropped by the kernel: {dropped}");
    }
    println!("Wrote {}", args.output.display());
    Ok(())
}
