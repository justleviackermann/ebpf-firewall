use aegis_xdp_common::{RateConfig, TokenBucketSnapshot};
use aya::maps::{HashMap, MapData};
use crate::clock::{monotonic_now_ns, BPF_F_LOCK};

// Best-effort cleanup: a packet can arrive between recheck and deletion.
pub(crate) fn cleanup_stale_buckets(
    rate_limit: &mut HashMap<MapData, [u8; 4], TokenBucketSnapshot>,
    rate_config: &HashMap<MapData, u8, RateConfig>,
) -> anyhow::Result<usize> {
    let config = rate_config.get(&0u8, 0)?;

    let mut candidates = Vec::new();

    for key in rate_limit.keys() {
        let ip = key?;

        let Ok(bucket) = rate_limit.get(&ip, BPF_F_LOCK) else {
            continue;
        };

        let now = monotonic_now_ns()?;

        if is_bucket_stale(&bucket, now, &config) {
            candidates.push(ip);
        }
    }

    let mut removed = 0;

    for ip in candidates {
        let Ok(bucket) = rate_limit.get(&ip, BPF_F_LOCK) else {
            continue;
        };

        let now = monotonic_now_ns()?;

        if is_bucket_stale(&bucket, now, &config) {
            rate_limit.remove(&ip)?;
            removed += 1;
        }
    }

    Ok(removed)
}

const MIN_IDLE_NS: u64 = 60 * 1_000_000_000;
fn is_bucket_stale(bucket: &TokenBucketSnapshot, now: u64, config: &RateConfig) -> bool {
    if bucket.generation != config.generation {
        return false;
    }

    if bucket.refill_rate == 0 {
        return false;
    }

    let idle_ns = now.saturating_sub(bucket.last_refill);

    let missing = bucket.capacity.saturating_sub(bucket.tokens);

    let refill_time_ns = missing.div_ceil(bucket.refill_rate);

    let expiration_ns = MIN_IDLE_NS.max(refill_time_ns);

    idle_ns >= expiration_ns
}
