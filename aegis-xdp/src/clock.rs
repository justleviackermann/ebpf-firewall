use std::io;
pub(crate) const BPF_F_LOCK: u64 = 4;
pub(crate) fn monotonic_now_ns() -> anyhow::Result<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };

    let ret = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };

    if ret != 0 {
        return Err(io::Error::last_os_error().into());
    }

    Ok(ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64)
}

