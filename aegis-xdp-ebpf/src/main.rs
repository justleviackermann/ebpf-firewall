#![no_std]
#![no_main]
use aya_ebpf::bindings::BPF_F_NO_PREALLOC;
use aya_ebpf::btf_maps::Array as BtfArray;
use aya_ebpf::macros::map;
use aya_ebpf::maps::{HashMap, PerCpuArray};
use aya_ebpf::{bindings::bpf_spin_lock, btf_maps::HashMap as BtfHashMap, macros::btf_map};
use aya_ebpf::{bindings::xdp_action, macros::xdp, programs::XdpContext};

use aegis_xdp_common::{RateConfig, TrafficStats};
mod packet;
mod rate_limit;
mod stats;
use packet::try_aegis_xdp;
use stats::update_stats;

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
static FALLBACK_BUCKET: BtfArray<TokenBucket, 1> = BtfArray::new();

#[btf_map]
static RATE_LIMIT: BtfHashMap<[u8; 4], TokenBucket, 10000> = BtfHashMap::new();

#[map]
static BLOCKLIST: HashMap<[u8; 4], u8> = HashMap::with_max_entries(1024, 0);

#[map]
static STATS: PerCpuArray<TrafficStats> = PerCpuArray::with_max_entries(1, 0);
#[map]
static RATE_CONFIG: HashMap<u8, RateConfig> = HashMap::with_max_entries(1, BPF_F_NO_PREALLOC);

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
#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
