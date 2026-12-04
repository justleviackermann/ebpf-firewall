mod blocklist;
mod cleanup;
mod cli;
mod clock;
mod config;
mod stats;
use anyhow::Context as _;
use aya::programs::{Xdp, XdpMode};
use clap::Parser;
use cleanup::cleanup_stale_buckets;
use cli::handle_command;
use clock::{BPF_F_LOCK, monotonic_now_ns};
use config::create_rate_config;
#[rustfmt::skip]
use log::{debug, warn};
use aegis_xdp_common::TokenBucketSnapshot;
use aegis_xdp_common::{RateConfig, TrafficStats};
use aya::maps::MapData;
use aya::maps::{Array, HashMap, PerCpuArray};
use std::io::{self, BufRead};
use tokio::signal;
use tokio::sync::mpsc;
use tokio::time::{self, Duration, MissedTickBehavior};
#[derive(Debug, Parser)]
struct Opt {
    #[clap(short, long, default_value = "eth0")]
    iface: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let opt = Opt::parse();

    env_logger::init();

    // Bump the memlock rlimit. This is needed for older kernels that don't use the
    // new memcg based accounting, see https://lwn.net/Articles/837122/
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime. This approach is recommended for most real-world use cases. If you would
    // like to specify the eBPF program at runtime rather than at compile-time, you can
    // reach for `Bpf::load_file` instead.
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/aegis-xdp"
    )))?;

    let mut rate_config = HashMap::<_, u8, RateConfig>::try_from(
        ebpf.take_map("RATE_CONFIG")
            .context("RATE_CONFIG map not found")?,
    )?;
    let mut blocklist = HashMap::<_, [u8; 4], u8>::try_from(
        ebpf.take_map("BLOCKLIST")
            .context("BLOCKLIST map not found")?,
    )?;
    let stats_map = PerCpuArray::<_, TrafficStats>::try_from(
        ebpf.take_map("STATS").context("STATS map not found")?,
    )?;
    // Start with an empty manual blocklist.
    let initial_config = create_rate_config(100, 100, 1)?;
    let mut rate_limit: HashMap<MapData, [u8; 4], TokenBucketSnapshot> = HashMap::try_from(
        ebpf.take_map("RATE_LIMIT")
            .context("RATE_LIMIT map not found")?,
    )?;
    rate_config.insert(0u8, initial_config, 0)?;
    let mut fallback_bucket = Array::<_, TokenBucketSnapshot>::try_from(
        ebpf.take_map("FALLBACK_BUCKET")
            .context("FALLBACK_BUCKET map not found")?,
    )?;
    let initial_bucket = TokenBucketSnapshot {
        _lock: 0,
        _padding: 0,
        tokens: initial_config.capacity,
        last_refill: monotonic_now_ns()?,
        refill_rate: initial_config.refill_rate,
        capacity: initial_config.capacity,
        generation: initial_config.generation,
    };

    fallback_bucket.set(0, initial_bucket, BPF_F_LOCK)?;
    match aya_log::EbpfLogger::init(&mut ebpf) {
        Err(e) => {
            // This can happen if you remove all log statements from your eBPF program.
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            // SAFETY: The logger owns its file descriptor, which stays open and unchanged
            // while the AsyncFd owns it. We only flush the logger, never replace it.
            let mut logger = unsafe {
                tokio::io::unix::AsyncFd::register_with_interest(
                    logger,
                    tokio::io::Interest::READABLE,
                )
            }?;
            tokio::task::spawn(async move {
                loop {
                    let mut guard = match logger.readable_mut().await {
                        Ok(guard) => guard,
                        Err(e) => {
                            warn!("logger stopped: {e}");
                            break;
                        }
                    };
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }
    let Opt { iface } = opt;
    let program: &mut Xdp = ebpf
        .program_mut("aegis_xdp")
        .context("XDP program not found")?
        .try_into()?;
    program.load()?;
    program.attach(&iface, XdpMode::default())
        .context("failed to attach the XDP program with default mode - try changing XdpMode::default() to XdpMode::Skb")?;

    let (tx, mut rx) = mpsc::channel::<String>(32);

    std::thread::spawn(move || {
        let stdin = io::stdin();

        for line in stdin.lock().lines() {
            match line {
                Ok(line) => {
                    if tx.blocking_send(line).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    eprintln!("Failed to read input: {}", e);
                    break;
                }
            }
        }
    });

    println!("Firewall ready on {iface}");
    cli::print_help();
    let mut cleanup_timer = time::interval(Duration::from_secs(10));

    cleanup_timer.set_missed_tick_behavior(MissedTickBehavior::Skip);

    cleanup_timer.tick().await;
    loop {
        tokio::select! {
            command = rx.recv() => {
                match command {
                    Some(command) => {
                        handle_command(
                            &command,
                            &mut blocklist,
                            &stats_map,
                            &mut rate_config,
                            &rate_limit,
                        );
                    }
                    None => break,
                }
            }

            _ = cleanup_timer.tick() => {
                match cleanup_stale_buckets(
                    &mut rate_limit,
                    &rate_config,
                ) {
                    Ok(removed) => {
                        if removed > 0 {
                            println!(
                                "Cleanup: removed {} stale buckets",
                                removed
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("Cleanup failed: {e}");
                    }
                }
            }

            result = signal::ctrl_c() => {
                result?;
                break;
            }
        }
    }
    Ok(())
}
