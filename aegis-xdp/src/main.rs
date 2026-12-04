use anyhow::Context as _;
use aya::programs::{Xdp, XdpMode};
use clap::Parser;
#[rustfmt::skip]
use log::{debug, warn};
use aegis_xdp_common::{RateConfig, TOKEN_SCALE, TrafficStats};
use aya::maps::MapData;
use aya::maps::{HashMap, PerCpuArray};
use std::io::{self, BufRead};
use std::net::Ipv4Addr;
use tokio::signal;
use tokio::sync::mpsc;
#[derive(Debug, Parser)]
struct Opt {
    #[clap(short, long, default_value = "eth0")]
    iface: String,
}

fn create_rate_config(
    refill_rate: u64,
    capacity: u64,
    generation: u64,
) -> anyhow::Result<RateConfig> {
    anyhow::ensure!(refill_rate > 0, "Refill rate must be positive");

    anyhow::ensure!(capacity > 0, "Capacity must be positive");

    anyhow::ensure!(generation > 0, "Generation must be positive");

    let scaled_capacity = capacity
        .checked_mul(TOKEN_SCALE)
        .context("Capacity is too large")?;

    Ok(RateConfig {
        refill_rate,
        capacity: scaled_capacity,
        generation,
    })
}

fn handle_command(
    command: &str,
    blocklist: &mut HashMap<MapData, [u8; 4], u8>,
    stats_map: &PerCpuArray<MapData, TrafficStats>,
    rate_config: &mut HashMap<MapData, u8, RateConfig>,
) {
    let mut parts = command.split_whitespace();

    let Some(action) = parts.next() else {
        return;
    };
    if action == "stats" {
        match read_stats(stats_map) {
            Ok(stats) => {
                println!("Total packets:   {}", stats.total);
                println!("Passed packets:  {}", stats.passed);
                println!("Dropped packets: {}", stats.dropped);
                println!("Aborted packets: {}", stats.aborted);
                println!("Total bytes:     {}", stats.bytes);
            }
            Err(e) => {
                println!("Failed to read stats: {}", e);
            }
        }

        return;
    }
    if action == "rate" {
        let Some(rate) = parts.next() else {
            if let Err(e) = show_rate_config(rate_config) {
                println!("Failed to read configuration: {}", e);
            }
            return;
        };

        let Some(capacity) = parts.next() else {
            println!("Usage: rate <refill_rate> <capacity>");
            return;
        };
        let (Ok(rate), Ok(capacity)) = (rate.parse::<u64>(), capacity.parse::<u64>()) else {
            println!("Rate and capacity must be unsigned integers");
            return;
        };

        if parts.next().is_some() {
            println!("Usage: rate <refill_rate> <capacity>");
            return;
        }

        match update_rate_config(rate_config, rate, capacity) {
            Ok(()) => {
                println!(
                    "Rate updated: {} packets/sec, burst capacity: {}",
                    rate, capacity
                );
            }
            Err(e) => {
                println!("Failed to update rate: {}", e);
            }
        }

        return;
    }
    let Some(ip) = parts.next() else {
        println!("IP address is required");
        return;
    };

    let ip = match ip.parse::<Ipv4Addr>() {
        Ok(addr) => addr,
        Err(_) => {
            println!("Invalid IPv4 address");
            return;
        }
    };

    let key = ip.octets();
    match action {
        "block" => match blocklist.insert(key, 1, 0) {
            Ok(_) => println!("Blocked {}", ip),
            Err(e) => println!("Failed to block: {}", e),
        },

        "unblock" => match blocklist.remove(&key) {
            Ok(_) => println!("Unblocked {}", ip),
            Err(e) => println!("Failed to unblock: {}", e),
        },

        _ => {
            println!("Unknown command: {}", action);
        }
    }
}

fn read_stats(
    stats_map: &PerCpuArray<aya::maps::MapData, TrafficStats>,
) -> anyhow::Result<TrafficStats> {
    let values = stats_map.get(&0, 0)?;

    let mut total = TrafficStats {
        total: 0,
        passed: 0,
        dropped: 0,
        aborted: 0,
        bytes: 0,
    };

    for stats in values.iter() {
        total.total += stats.total;
        total.passed += stats.passed;
        total.dropped += stats.dropped;
        total.aborted += stats.aborted;
        total.bytes += stats.bytes;
    }

    Ok(total)
}

fn update_rate_config(
    rate_config: &mut HashMap<MapData, u8, RateConfig>,
    refill_rate: u64,
    capacity: u64,
) -> anyhow::Result<()> {
    let current = rate_config.get(&0u8, 0)?;

    let generation = current
        .generation
        .checked_add(1)
        .context("Configuration generation overflow")?;

    let config = create_rate_config(refill_rate, capacity, generation)?;

    rate_config.insert(0u8, config, 0)?;

    Ok(())
}

fn show_rate_config(rate_config: &HashMap<MapData, u8, RateConfig>) -> anyhow::Result<()> {
    let config = rate_config.get(&0u8, 0)?;

    println!("Refill rate:    {} packets/sec", config.refill_rate);
    println!("Burst capacity: {} packets", config.capacity / TOKEN_SCALE);
    println!("Generation:     {}", config.generation);

    Ok(())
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
    let mut blocklist = HashMap::<_, [u8; 4], u8>::try_from(ebpf.take_map("BLOCKLIST").unwrap())?;
    let stats_map = PerCpuArray::<_, TrafficStats>::try_from(ebpf.take_map("STATS").unwrap())?;
    blocklist.insert([1, 1, 1, 1], 1, 0)?;
    let initial_config = create_rate_config(100, 100, 1)?;

    rate_config.insert(0u8, initial_config, 0)?;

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
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }
    let Opt { iface } = opt;
    let program: &mut Xdp = ebpf.program_mut("aegis_xdp").unwrap().try_into()?;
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

    println!(
        "Firewall ready. Commands: block <ip>, unblock <ip>,stats, rate <refill_rate><capacity>"
    );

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
        );                    }
                            None => break,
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
