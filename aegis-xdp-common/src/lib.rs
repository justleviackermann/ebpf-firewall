#![no_std]

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TrafficStats {
    pub total: u64,
    pub passed: u64,
    pub dropped: u64,
    pub aborted: u64,
    pub bytes: u64,
    pub blocklist_drops: u64,
    pub rate_limit_drops: u64,
    pub fallback_hits: u64,
    pub fallback_drops: u64,
    pub fallback_passes: u64,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RateConfig {
    pub refill_rate: u64,
    pub capacity: u64,
    pub generation: u64,
}
#[cfg(feature = "user")]
unsafe impl aya::Pod for TrafficStats {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for RateConfig {}
pub const TOKEN_SCALE: u64 = 1_000_000_000;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TokenBucketSnapshot {
    pub _lock: u32,
    pub _padding: u32,
    pub tokens: u64,
    pub last_refill: u64,
    pub refill_rate: u64,
    pub capacity: u64,
    pub generation: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for TokenBucketSnapshot {}
const _: () = assert!(core::mem::size_of::<TokenBucketSnapshot>() == 48);
