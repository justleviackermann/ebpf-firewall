use aegis_xdp_common::{TokenBucketSnapshot, TrafficStats, TOKEN_SCALE};
use aya::maps::{HashMap, MapData, PerCpuArray};
use std::net::Ipv4Addr;
use crate::clock::{monotonic_now_ns, BPF_F_LOCK};
pub(crate) fn inspect_buckets(rate_limit: &HashMap<MapData, [u8; 4], TokenBucketSnapshot>) {
    for key in rate_limit.keys() {
        let Ok(ip) = key else {
            continue;
        };

        let Ok(bucket) = rate_limit.get(&ip, BPF_F_LOCK) else {
            continue;
        };

        let now = match monotonic_now_ns() {
            Ok(now) => now,
            Err(e) => {
                eprintln!("Failed to read clock: {e}");
                return;
            }
        };

        let idle_ns = now.saturating_sub(bucket.last_refill);

        let idle_seconds = idle_ns as f64 / 1_000_000_000.0;

        println!(
            "IP: {}, tokens: {:.3}, idle: {:.2}s",
            Ipv4Addr::from(ip),
            bucket.tokens as f64 / TOKEN_SCALE as f64,
            idle_seconds
        );
    }
}
pub(crate) fn read_stats(stats_map: &PerCpuArray<MapData, TrafficStats>) -> anyhow::Result<TrafficStats> {
    let values = stats_map.get(&0, 0)?;

    let mut total = TrafficStats {
        total: 0,
        passed: 0,
        dropped: 0,
        aborted: 0,
        bytes: 0,
        blocklist_drops: 0,
        rate_limit_drops: 0,
        fallback_hits: 0,
        fallback_drops: 0,
        fallback_passes: 0,
    };

    for stats in values.iter() {
        total.total += stats.total;
        total.passed += stats.passed;
        total.dropped += stats.dropped;
        total.aborted += stats.aborted;
        total.bytes += stats.bytes;

        total.blocklist_drops += stats.blocklist_drops;
        total.rate_limit_drops += stats.rate_limit_drops;
        total.fallback_hits += stats.fallback_hits;
        total.fallback_drops += stats.fallback_drops;
        total.fallback_passes += stats.fallback_passes;
    }

    Ok(total)
}
