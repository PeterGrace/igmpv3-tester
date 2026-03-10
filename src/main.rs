#[macro_use]
extern crate tracing;

mod error;
mod multicast;

use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::Context;
use clap::Parser;
use console_subscriber as tokio_console_subscriber;
use indicatif::{ProgressBar, ProgressStyle};
use tracing_subscriber::fmt::format::FmtSpan;
use tracing_subscriber::{EnvFilter, Registry, prelude::*};

use crate::multicast::{JoinConfig, MulticastSocket};

// ── CLI ──────────────────────────────────────────────────────────────────────

/// IGMPv3 multicast group tester.
///
/// Joins an IPv4 multicast group and receives UDP packets until interrupted
/// with Ctrl+C.  Supports both ASM (Any-Source) and SSM (Source-Specific)
/// modes.  SSM mode (`--source`) triggers an IGMPv3 INCLUDE report; ASM mode
/// triggers an IGMPv3 EXCLUDE{} report on kernels that support it.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Multicast group address to join (224.0.0.0 – 239.255.255.255).
    #[arg(short = 'g', long)]
    group: Ipv4Addr,

    /// Network interface to join on (e.g. eth0, ens3).
    #[arg(short = 'i', long)]
    interface: String,

    /// Source address for IGMPv3 SSM (Source-Specific Multicast).
    /// When set, only traffic from this source is accepted (INCLUDE report).
    /// Omit for ASM mode (all sources accepted, EXCLUDE{} report).
    #[arg(short = 's', long)]
    source: Option<Ipv4Addr>,

    /// UDP port on which to receive multicast traffic.
    #[arg(short = 'p', long, default_value_t = 5000)]
    port: u16,
}

// ── Entry point ───────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = dotenv::dotenv();

    // region: tracing / tokio-console setup
    //
    // tokio-console is opt-in via TOKIO_CONSOLE_BIND env var.
    // Unconditionally calling spawn() panics when port 6669 is already in use.
    let console_layer = if std::env::var("TOKIO_CONSOLE_BIND").is_ok() {
        Some(tokio_console_subscriber::spawn())
    } else {
        None
    };
    // Default to "info" so join/leave events are always visible.
    // Override with RUST_LOG (e.g. RUST_LOG=debug) for verbose output.
    let filter_layer = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new("info"))
        .expect("valid tracing filter");
    let format_layer = tracing_subscriber::fmt::layer()
        .event_format(
            tracing_subscriber::fmt::format()
                .with_file(true)
                .with_thread_ids(true)
                .with_thread_names(true)
                .with_line_number(true),
        )
        .with_span_events(FmtSpan::NONE);

    let subscriber = Registry::default()
        .with(console_layer)
        .with(filter_layer)
        .with(format_layer);
    tracing::subscriber::set_global_default(subscriber)
        .expect("Failed to set tracing subscriber");
    // endregion

    let args = Args::parse();

    let mode_label = match args.source {
        Some(src) => format!("IGMPv3 SSM (source: {src})"),
        None => "ASM (IGMPv3 EXCLUDE{})".to_string(),
    };

    info!(
        group = %args.group,
        interface = %args.interface,
        source = ?args.source,
        port = args.port,
        mode = %mode_label,
        "Joining multicast group"
    );

    let config = JoinConfig {
        group: args.group,
        interface: args.interface.clone(),
        source: args.source,
        port: args.port,
    };

    let ms = MulticastSocket::join(config).context("Failed to join multicast group")?;

    info!(
        group = %args.group,
        interface = %args.interface,
        mode = %mode_label,
        "Successfully joined multicast group"
    );

    let socket = ms
        .into_tokio_socket()
        .context("Failed to create async socket")?;

    // ── Progress spinner ──────────────────────────────────────────────────
    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::with_template("{spinner:.green} {msg}")
            .expect("valid indicatif template")
            .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]),
    );
    pb.enable_steady_tick(Duration::from_millis(100));

    let update_msg = |packets: u64, bytes: u64| {
        format!(
            "{}:{} [{}] | Packets received: {} | Bytes received: {}",
            args.group, args.port, mode_label, packets, bytes
        )
    };

    pb.set_message(update_msg(0, 0));

    // ── Receive loop ──────────────────────────────────────────────────────
    let mut buf = vec![0u8; 65_535];
    let mut packet_count: u64 = 0;
    let mut byte_count: u64 = 0;

    // Periodic heartbeat so the user can confirm the loop is alive even when
    // no traffic arrives.  Fires every 5 seconds.
    let mut heartbeat = tokio::time::interval(Duration::from_secs(5));
    heartbeat.tick().await; // consume the initial immediate tick

    loop {
        tokio::select! {
            _ = heartbeat.tick() => {
                info!(packets = packet_count, bytes = byte_count, "Listening...");
                if pb.is_hidden() {
                    println!("listening... packets={packet_count} bytes={byte_count}");
                }
            }
            result = socket.recv_from(&mut buf) => {
                match result {
                    Ok((len, src)) => {
                        packet_count += 1;
                        byte_count += len as u64;
                        info!(src = %src, bytes = len, packet = packet_count, "Received packet");
                        if pb.is_hidden() {
                            // Non-TTY (e.g. piped through tee): print a plain line to stdout.
                            println!("pkt={packet_count} src={src} bytes={len} total_bytes={byte_count}");
                        } else {
                            pb.set_message(update_msg(packet_count, byte_count));
                        }
                    }
                    Err(e) => {
                        error!(error = %e, "Receive error");
                    }
                }
            }
            _ = tokio::signal::ctrl_c() => {
                pb.finish_with_message(format!(
                    "Left {} | Total packets: {} | Total bytes: {}",
                    args.group, packet_count, byte_count
                ));
                info!(
                    packets = packet_count,
                    bytes = byte_count,
                    "Ctrl+C received, leaving multicast group"
                );
                break;
            }
        }
    }

    Ok(())
}
