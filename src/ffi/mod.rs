use crate::MemoryError;

// Under Miri the real backend's syscalls are uninterpreted, so every call
// aborts before this crate's code is checked. `miri` stands in for it so the
// value handling above the FFI layer can still be examined for UB.
#[cfg(all(unix, miri))]
mod miri;
#[cfg(all(unix, miri))]
use miri as unix;

#[cfg(all(unix, not(miri)))]
mod unix;

#[cfg(unix)]
use libc::{MAP_ANONYMOUS, MAP_PRIVATE, PROT_NONE, PROT_READ, PROT_WRITE};

#[cfg(target_os = "linux")]
use libc::{MADV_DONTDUMP, c_void};

#[cfg(windows)]
mod win;
#[cfg(windows)]
use winapi::um::winnt::{MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READONLY, PAGE_READWRITE};

/// The alignment every pointer returned by [`mem_alloc`] is guaranteed to
/// have: the page size for `mmap`, the allocation granularity for
/// `VirtualAlloc`.
///
/// A `T` with a larger alignment cannot be stored: the page would only be
/// page-aligned, so every reference to the value would be misaligned (UB).
pub fn alloc_alignment() -> usize {
    #[cfg(unix)]
    {
        // SAFETY: `sysconf` has no memory-safety preconditions.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        // POSIX guarantees at least 4096 when the query fails.
        if page > 0 { page as usize } else { 4096 }
    }

    #[cfg(windows)]
    {
        // SAFETY: `GetSystemInfo` only writes into the struct it is given,
        // and an all-zero `SYSTEM_INFO` is a valid value of that type.
        let mut info: winapi::um::sysinfoapi::SYSTEM_INFO = unsafe { std::mem::zeroed() };
        unsafe { winapi::um::sysinfoapi::GetSystemInfo(&mut info) };
        info.dwAllocationGranularity as usize
    }
}

/// Allocates page-alined memory dynamically.
///
/// This function provides a cross-platform abstraction for memory allocation,
/// using `mmap` on Unix-like systems and `VirtualAlloc` on Windows. The allocated
/// memory is anonymous, meaning it is not backed by a file and is zero-initialized
/// by the OS.
///
/// # Arguments
///
/// * `len` - The size of the memory allocation in bytes.
///
/// # Returns
///
/// * `Ok(*mut T)` - A pointer to the allocated memory if the allocation succeeds.
/// * `Err(MemoryError)` - A memory allocation error if the operation fails.
///
/// # Platform-specific Behavior
///
/// * **Unix**: Uses `mmap` with `PROT_READ | PROT_WRITE` and `MAP_PRIVATE | MAP_ANONYMOUS`.
/// * **Windows**: Uses `VirtualAlloc` with `MEM_COMMIT | MEM_RESERVE` and `PAGE_READWRITE`.
///
/// # Safety
///
/// The returned pointer is uninitialized and must be properly managed by the caller.
/// Ensure that the allocated memory is deallocated appropriately to prevent memory leaks.
pub fn mem_alloc<T>(len: usize) -> Result<*mut T, MemoryError> {
    #[cfg(unix)]
    {
        unix::mmap(
            len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    }

    #[cfg(windows)]
    {
        win::virtual_alloc(
            std::ptr::null_mut(),
            len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    }
}

/// Deallocates previously allocated page-aligned memory.
///
/// This function provides a cross-platform abstraction for memory deallocation,
/// using `munmap` on Unix-like systems and `VirtualFree` on Windows. It ensures that
/// memory is properly released and can be reclaimed by the operating system.
///
/// # Arguments
///
/// * `ptr` - A pointer to the memory that was previously allocated.
/// * `len` - The size of the allocated memory in bytes. This must match the size
///   originally passed to [`mem_alloc`](fn.mem_alloc.html). Unix passes it to
///   `munmap`. Windows ignores it, because `MEM_RELEASE` requires a size of 0
///   and releases the whole reservation.
///
/// # Returns
///
/// * `Ok(())` - If the deallocation succeeds.
/// * `Err(MemoryError)` - If the operation fails.
///
/// # Platform-specific Behavior
///
/// * **Unix**: Uses `munmap` to release the memory.
/// * **Windows**: Uses `VirtualFree` with `MEM_RELEASE` and a size of 0, which
///   frees the entire reservation. `MEM_DECOMMIT` only returns the pages to the
///   reserved state, so the address space cannot be reused.
///
/// # Safety
///
/// * The `ptr` must be a valid, non-null pointer returned by [`mem_alloc`](fn.mem_alloc.html).
/// * On Unix, `len` must be correct: an over-long size can unmap neighboring mappings.
/// * After deallocation, the pointer must not be accessed again.
pub fn mem_dealloc<T>(ptr: *mut T, len: usize) -> Result<(), MemoryError> {
    #[cfg(unix)]
    {
        unix::munmap(ptr, len)
    }

    #[cfg(windows)]
    {
        // Size must be 0. MEM_RELEASE frees the whole reservation VirtualAlloc
        // created. MEM_DECOMMIT only decommits, leaving the pages reserved, so
        // every dropped secret would leak one allocation-granularity block
        // (64 KiB on the Windows targets this crate ships) until process exit.
        let _ = len;
        win::virtual_free(ptr, 0, MEM_RELEASE)
    }
}

/// Marks a memory region as inaccessible.
///
/// This function changes the protection settings of a previously allocated memory region
/// to prevent any read, write, or execute access.
///
/// # Arguments
///
/// * `ptr` - A pointer to the memory region.
/// * `len` - The size of the memory region in bytes.
///
/// # Returns
///
/// * `Ok(())` - If the operation succeeds.
/// * `Err(MemoryError)` - If the operation fails.
///
/// # Platform-specific Behavior
///
/// * **Unix**: Uses `mprotect` with `PROT_NONE`, making the memory completely inaccessible.
/// * **Windows**: Uses `VirtualProtect` with `PAGE_NOACCESS`, denying all access.
///
/// # Safety
///
/// * `ptr` must be a valid, non-null pointer to an allocated memory region.
/// * `len` must be correct, matching the size of the allocated region.
/// * Accessing the memory after calling this function will trigger a segmentation fault (Unix) or
///   access violation (Windows).
#[cfg(unix)]
pub fn mem_noaccess<T>(ptr: *mut T, len: usize) -> Result<(), MemoryError> {
    unix::mprotect(ptr, len, PROT_NONE)
}

/// Marks a memory region as read-only.
///
/// This function modifies the protection settings of a previously allocated memory region
/// to allow read access while preventing writes.
///
/// # Arguments
///
/// * `ptr` - A pointer to the memory region.
/// * `len` - The size of the memory region in bytes.
///
/// # Returns
///
/// * `Ok(())` - If the operation succeeds.
/// * `Err(MemoryError)` - If the operation fails.
///
/// # Platform-specific Behavior
///
/// * **Unix**: Uses `mprotect` with `PROT_READ`, making the memory readable but not writable or executable.
/// * **Windows**: Uses `VirtualProtect` with `PAGE_READONLY`, allowing only read access.
///
/// # Safety
///
/// * `ptr` must be a valid, non-null pointer to an allocated memory region.
/// * `len` must be correct, matching the size of the allocated region.
/// * Writing to the memory after calling this function will trigger a segmentation fault
///   (Unix) or an access violation (Windows).
pub fn mem_readonly<T>(ptr: *mut T, len: usize) -> Result<(), MemoryError> {
    #[cfg(unix)]
    {
        unix::mprotect(ptr, len, PROT_READ)
    }

    #[cfg(windows)]
    {
        win::virtual_protect(ptr, len, PAGE_READONLY, &mut 0)
    }
}

/// Marks a memory region as readable and writable.
///
/// This function modifies the protection settings of a previously allocated memory region
/// to allow both read and write access.
///
/// # Arguments
///
/// * `ptr` - A pointer to the memory region.
/// * `len` - The size of the memory region in bytes.
///
/// # Returns
///
/// * `Ok(())` - If the operation succeeds.
/// * `Err(MemoryError)` - If the operation fails.
///
/// # Platform-specific Behavior
///
/// * **Unix**: Uses `mprotect` with `PROT_READ | PROT_WRITE`, enabling both read and write access.
/// * **Windows**: Uses `VirtualProtect` with `PAGE_READWRITE`, allowing both read and write operations.
///
/// # Safety
///
/// * `ptr` must be a valid, non-null pointer to an allocated memory region.
/// * `len` must be correct, matching the size of the allocated region.
pub fn mem_readwrite<T>(ptr: *mut T, len: usize) -> Result<(), MemoryError> {
    #[cfg(unix)]
    {
        unix::mprotect(ptr, len, PROT_READ | PROT_WRITE)
    }

    #[cfg(windows)]
    {
        win::virtual_protect(ptr, len, PAGE_READWRITE, &mut 0)
    }
}

/// Locks a memory region to prevent it from being paged out into swap memory.
///
/// This function ensures that the specified memory region remains in physical
/// Random Access Memory (RAM) and is not swapped to disk by the operating system.
///
/// # Arguments
///
/// * `ptr` - A pointer to the memory region.
/// * `len` - The size of the memory region in bytes.
///
/// # Returns
///
/// * `Ok(())` - If the operation succeeds.
/// * `Err(MemoryError)` - If the operation fails.
///
/// # Platform-specific Behavior
///
/// * **Unix**: Uses `mlock`, which prevents the specified memory range from being swapped out.
/// * **Windows**: Uses `VirtualLock`, which locks the memory in RAM and prevents paging.
///   - **Windows Limitation**:
///     - All pages in the specified region must be committed.
///     - Memory protected with `PAGE_NOACCESS` cannot be locked.
///
/// # Safety
///
/// * `ptr` must be a valid, non-null pointer to an allocated memory region.
/// * `len` must be correct, matching the size of the allocated region.
/// * Excessive use of locked memory may cause system-wide performance degradation.
/// * On some systems, locking memory may require elevated privileges.
pub fn mem_lock<T>(ptr: *mut T, len: usize) -> Result<(), MemoryError> {
    #[cfg(unix)]
    {
        unix::mlock(ptr, len)
    }

    #[cfg(windows)]
    {
        win::virtual_lock(ptr, len)
    }
}

/// Unlocks a previously locked memory region, allowing it to be paged out.
///
/// This function reverses the effect of [`mem_lock`](fn.mem_lock.html), allowing the operating system
/// to move the specified memory region back into the page file or swap space if necessary.
///
/// # Arguments
///
/// * `ptr` - A pointer to the memory region.
/// * `len` - The size of the memory region in bytes.
///
/// # Returns
///
/// * `Ok(())` - If the operation succeeds.
/// * `Err(MemoryError)` - If the operation fails.
///
/// # Platform-specific Behavior
///
/// * **Unix**: Uses `munlock`, allowing the specified memory range to be swapped out.
/// * **Windows**: Uses `VirtualUnlock`, allowing the memory to be paged.
///
/// # Safety
///
/// * `ptr` must be a valid, non-null pointer to an allocated memory region.
/// * `len` must be correct, matching the size of the locked region.
/// * Unlocking memory that was never locked may result in undefined behavior on some platforms.
pub fn mem_unlock<T>(ptr: *mut T, len: usize) -> Result<(), MemoryError> {
    // A locked page may have held a secret, and it is only unlocked on its
    // way out, after the wipe. Debug builds (tests, mutation runs) check that
    // it really is zero, so a skipped wipe fails loudly instead of handing the
    // secret back to the OS. Pages that were never locked are never written,
    // and may be huge (a failed 4 TiB request), so they are not read here.
    debug_assert!(
        crate::ptr_ops::is_zeroed(ptr as *const u8, len),
        "memsafe: locked page released before it was wiped"
    );

    #[cfg(unix)]
    {
        unix::munlock(ptr, len)
    }

    #[cfg(windows)]
    {
        win::virtual_unlock(ptr, len)
    }
}

#[cfg(target_os = "linux")]
pub fn mem_no_dump<T>(ptr: *mut T, len: usize) -> Result<(), MemoryError> {
    unix::madvice(ptr as *mut c_void, len, MADV_DONTDUMP)
}

/// Tells the kernel to zero this memory range in any forked child.
///
/// Without this, `fork()` gives the child a copy-on-write copy of the secret
/// page *without* the `mlock` — an unlocked, swappable copy in a process that
/// may not know it holds one. `MADV_WIPEONFORK` (Linux 4.14+) makes the
/// kernel replace the child's view of the range with zero-filled pages.
#[cfg(target_os = "linux")]
pub fn mem_wipe_on_fork<T>(ptr: *mut T, len: usize) -> Result<(), MemoryError> {
    unix::madvice(ptr as *mut c_void, len, libc::MADV_WIPEONFORK)
}

/// `alloc_alignment` decides which `T` may be stored, so check it on every
/// platform, including Windows, where the integration tests that exercise it
/// end to end (`tests/hardening.rs`) do not run.
#[cfg(test)]
mod alignment_tests {
    use super::{alloc_alignment, mem_alloc, mem_dealloc};

    #[test]
    fn alloc_alignment_is_a_power_of_two_of_at_least_one_page() {
        let align = alloc_alignment();
        assert!(align.is_power_of_two(), "{align} is not a power of two");
        assert!(align >= 4096, "{align} is smaller than any page size");
    }

    /// `VirtualAlloc` hands out 64 KiB-aligned regions on every Windows
    /// version and architecture.
    #[cfg(windows)]
    #[test]
    fn alloc_alignment_is_the_allocation_granularity_on_windows() {
        assert_eq!(alloc_alignment(), 65536);
    }

    /// The promise `alloc_alignment` makes is about real allocations: check
    /// that `mem_alloc` keeps it.
    #[test]
    fn mem_alloc_returns_pointers_aligned_to_alloc_alignment() {
        let align = alloc_alignment();
        for len in [1, 4096, 65536 + 1] {
            let ptr: *mut u8 = mem_alloc(len).unwrap();
            assert_eq!(
                ptr as usize % align,
                0,
                "len {len}: {ptr:p} not {align}-aligned"
            );
            mem_dealloc(ptr, len).unwrap();
        }
    }
}

/// What the Windows kernel reports for a secret's memory. Like the Linux /proc
/// tests, these ask the OS rather than trust the crate. (Two `cfg`s rather
/// than `cfg(all(windows, test))`: cargo-mutants only skips test code it can
/// see is `cfg(test)`, and would otherwise mutate these helpers.)
#[cfg(test)]
#[cfg(windows)]
mod tests {
    use std::sync::{Mutex, MutexGuard};
    use winapi::ctypes::c_void;
    use winapi::um::memoryapi::VirtualQuery;
    use winapi::um::processthreadsapi::GetCurrentProcess;
    use winapi::um::psapi::{PSAPI_WORKING_SET_EX_INFORMATION, QueryWorkingSetEx};
    use winapi::um::winnt::{MEM_FREE, MEMORY_BASIC_INFORMATION, PAGE_READONLY, PAGE_READWRITE};

    /// Windows can hand a just-released reservation to the next allocation
    /// at once, so a test that checks a freed address must not run while
    /// another test allocates. Every test here holds this lock.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn serial() -> MutexGuard<'static, ()> {
        SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn query(addr: *const c_void) -> MEMORY_BASIC_INFORMATION {
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let written = unsafe { VirtualQuery(addr, &mut info, std::mem::size_of_val(&info)) };
        assert_ne!(written, 0, "VirtualQuery failed");
        info
    }

    /// Drop must hand the address space back. `MEM_DECOMMIT` leaves the region
    /// reserved, so `VirtualQuery` would still report `MEM_RESERVE` here.
    #[test]
    fn drop_releases_the_reservation() {
        let _serial = serial();
        let mut secret = crate::Secret::<32>::new_with(|buf| buf[0] = 0xAB).unwrap();
        let addr = {
            let view = secret.read().unwrap();
            view.as_ptr() as *const c_void
        };
        drop(secret);

        assert_eq!(
            query(addr).State,
            MEM_FREE,
            "dropped secret must release its reservation"
        );
    }

    /// A construction that fails after `init` has written to the page must
    /// release the reservation too, on the rollback path.
    #[test]
    fn failed_construction_releases_the_reservation() {
        let _serial = serial();
        let addr = std::cell::Cell::new(std::ptr::null());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::Secret::<32>::new_with(|buf| {
                buf[0] = 0xAB;
                addr.set(buf.as_ptr() as *const c_void);
                panic!("simulated init failure");
            })
        }));
        assert!(result.is_err(), "the panic must reach the caller");

        assert_eq!(
            query(addr.get()).State,
            MEM_FREE,
            "a failed construction must release its reservation"
        );
    }

    /// The seal as the kernel sees it: read-only at rest (the lowest state
    /// Windows allows here), read-write only under a write guard, and
    /// read-only again once that guard drops.
    #[test]
    fn kernel_reports_protection_transitions() {
        let _serial = serial();
        let mut secret = crate::Secret::<32>::new_with(|buf| buf[0] = 1).unwrap();
        let addr = {
            let view = secret.read().unwrap();
            view.as_ptr() as *const c_void
        };
        assert_eq!(query(addr).Protect, PAGE_READONLY, "sealed at rest");
        {
            let _writer = secret.write().unwrap();
            assert_eq!(query(addr).Protect, PAGE_READWRITE, "write guard open");
        }
        assert_eq!(
            query(addr).Protect,
            PAGE_READONLY,
            "sealed again after the write guard"
        );
    }

    /// The page must be locked in RAM (`VirtualLock`), as the kernel sees it.
    #[test]
    fn kernel_reports_the_page_locked() {
        let _serial = serial();
        let mut secret = crate::Secret::<32>::new_with(|buf| buf[0] = 1).unwrap();
        let view = secret.read().unwrap();

        let mut info: PSAPI_WORKING_SET_EX_INFORMATION = unsafe { std::mem::zeroed() };
        info.VirtualAddress = view.as_ptr() as *mut c_void;
        let ok = unsafe {
            QueryWorkingSetEx(
                GetCurrentProcess(),
                (&mut info as *mut PSAPI_WORKING_SET_EX_INFORMATION).cast(),
                std::mem::size_of_val(&info) as u32,
            )
        };
        assert_ne!(ok, 0, "QueryWorkingSetEx failed");
        assert_eq!(info.VirtualAttributes.Valid(), 1, "page must be resident");
        assert_eq!(
            info.VirtualAttributes.Locked(),
            1,
            "page must be locked in RAM"
        );
    }
}
