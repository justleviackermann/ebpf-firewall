#![no_std]
#![no_main]
use aya_ebpf::bindings::BPF_F_NO_PREALLOC;
use aya_ebpf::helpers::generated::{bpf_spin_lock, bpf_spin_unlock};
use aya_ebpf::macros::map;
use aya_ebpf::maps::{HashMap, PerCpuArray};
use aya_ebpf::{bindings::BPF_NOEXIST, helpers::bpf_ktime_get_ns};
use aya_ebpf::{bindings::bpf_spin_lock, btf_maps::HashMap as BtfHashMap, macros::btf_map};
use aya_ebpf::{bindings::xdp_action, macros::xdp, programs::XdpContext};
use aya_log_ebpf::info;

use aegis_xdp_common::{RateConfig, TOKEN_SCALE, TrafficStats};
use core::mem::size_of;

#[repr(C)]
struct TokenBucket {
    lock: bpf_spin_lock,
    _padding: u32,
    tokens: u64,
    last_refill: u64,
    refill_rate: u64,
    capacity: u64,
    generation: u64,
}

#[btf_map]
static RATE_LIMIT: BtfHashMap<[u8; 4], TokenBucket, 10000> = BtfHashMap::new();

#[map]
static BLOCKLIST: HashMap<[u8; 4], u8> = HashMap::with_max_entries(1024, 0);

#[map]
static STATS: PerCpuArray<TrafficStats> = PerCpuArray::with_max_entries(1, 0);
#[map]
static RATE_CONFIG: HashMap<u8, RateConfig> = HashMap::with_max_entries(1, BPF_F_NO_PREALLOC);
#[repr(C)]
struct EthHdr {
    dst_addr: [u8; 6],
    src_addr: [u8; 6],
    ether_type: [u8; 2],
}
#[repr(C)]
struct Ipv4Hdr {
    version_ihl: u8,
    dscp_ecn: u8,
    total_length: [u8; 2],
    identification: [u8; 2],
    flags_fragment: [u8; 2],
    ttl: u8,
    protocol: u8,
    checksum: [u8; 2],
    src_addr: [u8; 4],
    dst_addr: [u8; 4],
}

#[inline(always)]
fn check_rate_limit(src_ip: &[u8; 4]) -> bool {
    let now = unsafe { bpf_ktime_get_ns() };
    let config = match unsafe { RATE_CONFIG.get(&0) } {
        Some(config) => *config,
        None => return true,
    };

    let Some(bucket) = get_or_create_bucket(src_ip, now, &config) else {
        return true;
    };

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
#[xdp]
pub fn aegis_xdp(ctx: XdpContext) -> u32 {
    let packet_len = (ctx.data_end() - ctx.data()) as u64;

    let action = match try_aegis_xdp(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    };

    update_stats(action, packet_len);

    action
}
#[inline(always)]
fn update_stats(action: u32, packet_len: u64) {
    if let Some(stats) = STATS.get_ptr_mut(0) {
        unsafe {
            (*stats).total += 1;
            (*stats).bytes += packet_len;

            match action {
                xdp_action::XDP_PASS => {
                    (*stats).passed += 1;
                }
                xdp_action::XDP_DROP => {
                    (*stats).dropped += 1;
                }
                xdp_action::XDP_ABORTED => {
                    (*stats).aborted += 1;
                }
                _ => {}
            }
        }
    }
}

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, u32> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = size_of::<T>();

    if start + offset + len > end {
        return Err(0);
    }

    Ok((start + offset) as *const T)
}
fn try_aegis_xdp(ctx: XdpContext) -> Result<u32, u32> {
    let eth_hdr = ptr_at::<EthHdr>(&ctx, 0)?;

    let ether_type = unsafe { (*eth_hdr).ether_type };
    let ether_type = u16::from_be_bytes(ether_type);

    if ether_type != 0x0800 {
        return Ok(xdp_action::XDP_PASS);
    }

    let ipv4_hdr = ptr_at::<Ipv4Hdr>(&ctx, size_of::<EthHdr>())?;

    // Validate version and IHL
    let version_ihl = unsafe { (*ipv4_hdr).version_ihl };

    let version = version_ihl >> 4;
    let ihl = version_ihl & 0x0F;

    if version != 4 || ihl < 5 {
        return Err(0);
    }

    // Validate header length
    let header_len = (ihl as usize) * 4;

    if ctx.data() + size_of::<EthHdr>() + header_len > ctx.data_end() {
        return Err(0);
    }

    // Validate total length
    let total_length = unsafe { (*ipv4_hdr).total_length };
    let total_length = u16::from_be_bytes(total_length) as usize;

    if total_length < header_len {
        return Err(0);
    }

    if ctx.data() + size_of::<EthHdr>() + total_length > ctx.data_end() {
        return Err(0);
    }

    // Extract source IP
    let src_ip = unsafe { (*ipv4_hdr).src_addr };

    // Firewall rule

    if unsafe { BLOCKLIST.get(&src_ip) }.is_some() {
        info!(
            &ctx,
            "Blocked packet from {}.{}.{}.{}", src_ip[0], src_ip[1], src_ip[2], src_ip[3]
        );

        return Ok(xdp_action::XDP_DROP);
    }
    if !check_rate_limit(&src_ip) {
        return Ok(xdp_action::XDP_DROP);
    }
    Ok(xdp_action::XDP_PASS)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
