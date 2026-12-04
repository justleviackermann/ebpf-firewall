#![no_std]

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TrafficStats {
    pub total: u64,
    pub passed: u64,
    pub dropped: u64,
    pub aborted: u64,
    pub bytes: u64,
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
