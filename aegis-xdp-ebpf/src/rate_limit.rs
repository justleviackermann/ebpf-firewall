use super::{TokenBucket, RATE_CONFIG, RATE_LIMIT, FALLBACK_BUCKET, STATS};
use aegis_xdp_common::{RateConfig, TOKEN_SCALE};
use aya_ebpf::{bindings::{bpf_spin_lock, BPF_NOEXIST}, helpers::bpf_ktime_get_ns};
use aya_ebpf::helpers::generated::{bpf_spin_lock, bpf_spin_unlock};
#[inline(always)]
fn process_bucket(bucket: *mut TokenBucket, now: u64, config: &RateConfig) -> bool {
    unsafe {
        let lock = &raw mut (*bucket).lock;
        bpf_spin_lock(lock);

        if now > (*bucket).last_refill {
            let elapsed = now - (*bucket).last_refill;
            let remaining = (*bucket).capacity - (*bucket).tokens;
            let rate = (*bucket).refill_rate;

            if rate != 0 {
                if elapsed > remaining / rate {
                    (*bucket).tokens = (*bucket).capacity;
                } else {
                    (*bucket).tokens += elapsed * rate;
                }
            }

            (*bucket).last_refill = now;
        }

        if config.generation > (*bucket).generation {
            (*bucket).refill_rate = config.refill_rate;
            (*bucket).capacity = config.capacity;
            (*bucket).tokens = (*bucket).tokens.min(config.capacity);
            (*bucket).generation = config.generation;
        }

        let allowed = (*bucket).tokens >= TOKEN_SCALE;

        if allowed {
            (*bucket).tokens -= TOKEN_SCALE;
        }

        bpf_spin_unlock(lock);

        allowed
    }
}
#[inline(always)]
pub(crate) fn check_rate_limit(src_ip: &[u8; 4]) -> bool {
    let now = unsafe { bpf_ktime_get_ns() };

    let config = match unsafe { RATE_CONFIG.get(&0) } {
        Some(config) => *config,
        None => return true,
    };

    if let Some(bucket) = get_or_create_bucket(src_ip, now, &config) {
        let allowed = process_bucket(bucket, now, &config);

        if !allowed {
            if let Some(stats) = STATS.get_ptr_mut(0) {
                unsafe {
                    (*stats).rate_limit_drops += 1;
                }
            }
        }

        return allowed;
    }

    let allowed = match FALLBACK_BUCKET.get_ptr_mut(0) {
        Some(bucket) => process_bucket(bucket, now, &config),
        None => false,
    };

    if let Some(stats) = STATS.get_ptr_mut(0) {
        unsafe {
            (*stats).fallback_hits += 1;

            if allowed {
                (*stats).fallback_passes += 1;
            } else {
                (*stats).fallback_drops += 1;
            }
        }
    }

    allowed
}

#[inline(always)]
fn get_or_create_bucket(
    src_ip: &[u8; 4],
    now: u64,
    config: &RateConfig,
) -> Option<*mut TokenBucket> {
    if let Some(ptr) = RATE_LIMIT.get_ptr_mut(src_ip) {
        return Some(ptr);
    }

    let bucket = TokenBucket {
        lock: bpf_spin_lock { val: 0 },
        _padding: 0,

        tokens: config.capacity,
        last_refill: now,

        refill_rate: config.refill_rate,
        capacity: config.capacity,
        generation: config.generation,
    };
    let _ = RATE_LIMIT.insert(src_ip, &bucket, BPF_NOEXIST as u64);

    RATE_LIMIT.get_ptr_mut(src_ip)
}
