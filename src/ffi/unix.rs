use crate::error::MemoryError;

/// Wrapper over `mmap`. Full documentation with `man mmap`.
pub fn mmap<T>(
    len: usize,
    prot: i32,
    flags: i32,
    fd: i32,
    offset: isize,
) -> Result<*mut T, MemoryError> {
    let mmap_offset = if cfg!(target_pointer_width = "32") {
        offset as i32 as libc::off_t
    } else {
        offset as libc::off_t // Default to i64 for other architectures
    };
    let ptr = unsafe { libc::mmap(std::ptr::null_mut(), len, prot, flags, fd, mmap_offset) };
    if ptr == libc::MAP_FAILED {
        Err(std::io::Error::last_os_error().into())
    } else {
        Ok(ptr as *mut T)
    }
}

/// Wrapper over `mprotect`. Full documentation with `man mprotect`.
pub fn mprotect<T>(ptr: *mut T, len: usize, prot: i32) -> Result<(), MemoryError> {
    if unsafe { libc::mprotect(ptr as *mut libc::c_void, len, prot) } != 0 {
        Err(std::io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}

/// Wrapper over `mlock`. Full documentation with `man mlock`.
pub fn mlock<T>(ptr: *mut T, len: usize) -> Result<(), MemoryError> {
    if unsafe { libc::mlock(ptr as *const libc::c_void, len) } != 0 {
        Err(std::io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}

/// Wrapper over `madvise`. Full documentation with `man madvise`.
#[cfg(target_os = "linux")]
pub fn madvice<T>(ptr: *mut T, len: usize, advice: i32) -> Result<(), MemoryError> {
    if unsafe { libc::madvise(ptr as *mut libc::c_void, len, advice) } != 0 {
        Err(std::io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}

/// Wrapper over `minherit`. Full documentation with `man minherit`.
#[cfg(target_os = "freebsd")]
pub fn minherit<T>(ptr: *mut T, len: usize, inherit: i32) -> Result<(), MemoryError> {
    if unsafe { libc::minherit(ptr as *mut libc::c_void, len, inherit) } != 0 {
        Err(std::io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}

/// Wrapper over `munlock`. Full documentation with `man munlock`.
pub fn munlock<T>(ptr: *mut T, len: usize) -> Result<(), MemoryError> {
    if unsafe { libc::munlock(ptr as *mut libc::c_void, len) } != 0 {
        Err(std::io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}

/// Wrapper over `munmap`. Full documentation with `man munmap`.
pub fn munmap<T>(ptr: *mut T, len: usize) -> Result<(), MemoryError> {
    //
    if unsafe { libc::munmap(ptr as *mut libc::c_void, len) } != 0 {
        Err(std::io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}

/// Error-branch tests: every wrapper must translate a failing syscall into
/// `Err(MemoryError)` instead of silently returning `Ok`. Each test feeds the
/// syscall an argument POSIX defines as invalid (unmapped address, overflowing
/// range, unaligned pointer), so the failures are deterministic across the
/// Unix platforms in CI.
#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: usize = 4096;

    #[test]
    fn mmap_error_on_absurd_length() {
        // A mapping the size of the whole address space can never succeed.
        let result = mmap::<u8>(
            usize::MAX,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert!(result.is_err());
    }

    #[test]
    fn mprotect_error_on_unmapped_address() {
        // The zero page is never mapped in a hosted process. FreeBSD clamps
        // the range to the lowest user address instead, leaving it empty,
        // and an empty mprotect succeeds; use the never-mappable top page of
        // the address space there. (Not everywhere: under qemu user-mode,
        // as on the 32-bit cross targets, the top page can be valid.)
        #[cfg(not(target_os = "freebsd"))]
        let ptr = std::ptr::null_mut::<u8>();
        #[cfg(target_os = "freebsd")]
        let ptr = (usize::MAX & !(PAGE - 1)) as *mut u8;
        let result = mprotect(ptr, PAGE, libc::PROT_READ);
        assert!(result.is_err());
    }

    #[test]
    fn mlock_error_on_out_of_range_address() {
        // The top page of the address space is never mappable; locking it
        // must fail. (NULL is not used here: on macOS the reserved
        // __PAGEZERO region makes mlock(NULL) succeed.)
        let ptr = (usize::MAX & !(PAGE - 1)) as *mut u8;
        let result = mlock(ptr, PAGE);
        assert!(result.is_err());
    }

    /// True when the tests run under a user-mode emulator (the cross/qemu CI
    /// targets), where qemu translates guest addresses into its own host
    /// address space and edge-case syscall semantics stop matching a real
    /// kernel's. cross images export these variables into the test process.
    fn emulated_kernel() -> bool {
        std::env::vars().any(|(k, _)| {
            k == "QEMU_LD_PREFIX"
                || k == "CROSS_RUNNER"
                || (k.starts_with("CARGO_TARGET_") && k.ends_with("_RUNNER"))
        })
    }

    #[test]
    fn munlock_error_on_unmapped_page() {
        // Unlocking the top page of the address space fails with ENOMEM on
        // both Linux and the BSDs/macOS: the range is never mapped. (A
        // `usize::MAX` length is NOT used here: Linux page-aligns the length,
        // which wraps it to zero, and a zero-length munlock succeeds.)
        let ptr = (usize::MAX & !(PAGE - 1)) as *mut u8;
        let result = munlock(ptr, PAGE);
        // Under qemu the "unmapped" guest page maps to arbitrary host memory
        // and munlock can succeed; only a real kernel gives the guarantee.
        if emulated_kernel() && result.is_ok() {
            eprintln!("skipping: qemu user-mode emulation does not reproduce munlock semantics");
            return;
        }
        assert!(result.is_err());
    }

    #[test]
    fn munmap_error_on_unaligned_pointer() {
        // POSIX requires the munmap address to be page-aligned.
        let result = munmap(std::ptr::dangling_mut::<u8>(), PAGE);
        assert!(result.is_err());
    }
}
