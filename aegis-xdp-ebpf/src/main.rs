#![no_std]
#![no_main]
use aegis_xdp_common::TrafficStats;
use aya_ebpf::macros::map;
use aya_ebpf::maps::{HashMap, PerCpuArray};
use aya_ebpf::{bindings::xdp_action, macros::xdp, programs::XdpContext};
use aya_log_ebpf::info;
use core::mem::size_of;
#[map]
static BLOCKLIST: HashMap<[u8; 4], u8> = HashMap::with_max_entries(1024, 0);

#[map]
static STATS: PerCpuArray<TrafficStats> = PerCpuArray::with_max_entries(1, 0);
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
