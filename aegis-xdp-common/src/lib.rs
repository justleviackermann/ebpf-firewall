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

#[cfg(feature = "user")]
unsafe impl aya::Pod for TrafficStats {}
