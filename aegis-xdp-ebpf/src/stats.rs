use super::STATS;
use aya_ebpf::bindings::xdp_action;
#[inline(always)]
pub(crate) fn update_stats(action: u32, packet_len: u64) {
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
pub(crate) fn record_blocklist_drop() {
    if let Some(stats) = STATS.get_ptr_mut(0) {
        unsafe { (*stats).blocklist_drops += 1; }
    }
}
