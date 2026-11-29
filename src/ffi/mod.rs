use crate::MemoryError;
use crate::error::Operation;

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
use libc::c_void;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(windows)]
mod win;
#[cfg(windows)]
use winapi::um::winnt::{MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READONLY, PAGE_READWRITE};

/// Test-only (`--cfg memsafe_fault_injection`): make a step fail on demand.
#[cfg(memsafe_fault_injection)]
pub mod fault {
    use crate::MemoryError;
    use crate::error::Operation;
    use std::cell::Cell;

    thread_local! {
        static NEXT_FAILURE: Cell<Option<(Operation, Option<i32>)>> = const { Cell::new(None) };
        #[cfg(target_os = "linux")]
        static KERNEL: Cell<Option<(u32, u32)>> = const { Cell::new(None) };
    }

    /// Make the next `operation` on this thread fail, once.
    pub fn fail_next(operation: Operation) {
        NEXT_FAILURE.with(|next| next.set(Some((operation, None))));
    }

    /// Like [`fail_next`], with this OS error code (e.g. `EINVAL`).
    pub fn fail_next_with(operation: Operation, errno: i32) {
        NEXT_FAILURE.with(|next| next.set(Some((operation, Some(errno)))));
    }

    /// Pretend this thread runs on Linux `major.minor`.
    #[cfg(target_os = "linux")]
    pub fn pretend_kernel(major: u32, minor: u32) {
        KERNEL.with(|kernel| kernel.set(Some((major, minor))));
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn pretended_kernel() -> Option<(u32, u32)> {
        KERNEL.with(Cell::get)
    }

    /// Fails once if a test asked for `operation` to fail. Runs before the OS call.
    pub(crate) fn check(operation: Operation) -> Result<(), MemoryError> {
        NEXT_FAILURE.with(|next| match next.get() {
            Some((target, errno)) if target == operation => {
                next.set(None);
                let err = match errno {
                    Some(code) => std::io::Error::from_raw_os_error(code),
                    None => std::io::Error::other("injected failure"),
                };
                Err(MemoryError::from(err).during(operation))
            }
            _ => Ok(()),
        })
    }
}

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
    #[cfg(memsafe_fault_injection)]
    fault::check(Operation::Allocate)?;

    os_alloc(len).map_err(|e| e.during(Operation::Allocate))
}

/// The junk byte `memsafe_dirty_pages` fills fresh pages with.
#[cfg(memsafe_dirty_pages)]
pub const DIRTY_PAGE_BYTE: u8 = 0xA5;

fn os_alloc<T>(len: usize) -> Result<*mut T, MemoryError> {
    #[cfg(unix)]
    {
        // FreeBSD: exclude from core dumps at map time.
        #[cfg(target_os = "freebsd")]
        let flags = MAP_PRIVATE | MAP_ANONYMOUS | libc::MAP_NOCORE;
        #[cfg(not(target_os = "freebsd"))]
        let flags = MAP_PRIVATE | MAP_ANONYMOUS;

        unix::mmap(len, PROT_READ | PROT_WRITE, flags, -1, 0)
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
    #[cfg(memsafe_fault_injection)]
    fault::check(Operation::Release)?;

    #[cfg(unix)]
    {
        unix::munmap(ptr, len).map_err(|e| e.during(Operation::Release))
    }

    #[cfg(windows)]
    {
        // Size must be 0. MEM_RELEASE frees the whole reservation VirtualAlloc
        // created. MEM_DECOMMIT only decommits, leaving the pages reserved, so
        // every dropped secret would leak one allocation-granularity block
        // (64 KiB on the Windows targets this crate ships) until process exit.
        let _ = len;
        win::virtual_free(ptr, 0, MEM_RELEASE).map_err(|e| e.during(Operation::Release))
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
    #[cfg(memsafe_fault_injection)]
    fault::check(Operation::Protect)?;

    unix::mprotect(ptr, len, PROT_NONE).map_err(|e| e.during(Operation::Protect))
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
    #[cfg(memsafe_fault_injection)]
    fault::check(Operation::Protect)?;

    #[cfg(unix)]
    {
        unix::mprotect(ptr, len, PROT_READ).map_err(|e| e.during(Operation::Protect))
    }

    #[cfg(windows)]
    {
        win::virtual_protect(ptr, len, PAGE_READONLY, &mut 0)
            .map_err(|e| e.during(Operation::Protect))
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
    #[cfg(memsafe_fault_injection)]
    fault::check(Operation::Protect)?;

    #[cfg(unix)]
    {
        unix::mprotect(ptr, len, PROT_READ | PROT_WRITE).map_err(|e| e.during(Operation::Protect))
    }

    #[cfg(windows)]
    {
        win::virtual_protect(ptr, len, PAGE_READWRITE, &mut 0)
            .map_err(|e| e.during(Operation::Protect))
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
    #[cfg(memsafe_fault_injection)]
    fault::check(Operation::Lock)?;

    #[cfg(unix)]
    let locked = unix::mlock(ptr, len).map_err(|e| e.during(Operation::Lock));
    #[cfg(windows)]
    let locked = win::virtual_lock(ptr, len).map_err(|e| e.during(Operation::Lock));

    // Test-only: fill new pages with junk, like a kernel that fails to zero them.
    // Done after locking, so a reservation too big to lock is never touched.
    #[cfg(memsafe_dirty_pages)]
    if locked.is_ok() {
        // SAFETY: fresh, writable allocation of `len` bytes.
        unsafe { std::ptr::write_bytes(ptr.cast::<u8>(), DIRTY_PAGE_BYTE, len) };
    }

    locked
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
    #[cfg(memsafe_fault_injection)]
    fault::check(Operation::Unlock)?;

    #[cfg(unix)]
    {
        unix::munlock(ptr, len).map_err(|e| e.during(Operation::Unlock))
    }

    #[cfg(windows)]
    {
        win::virtual_unlock(ptr, len).map_err(|e| e.during(Operation::Unlock))
    }
}

/// Leaves the range out of core dumps (`MADV_DONTDUMP`, Linux 3.4+). FreeBSD uses `MAP_NOCORE`.
#[cfg(target_os = "linux")]
pub fn mem_no_dump<T>(ptr: *mut T, len: usize) -> Result<(), MemoryError> {
    optional(&DONT_DUMP_WORKED, (3, 4), || {
        #[cfg(memsafe_fault_injection)]
        fault::check(Operation::ExcludeFromCoreDumps)?;

        unix::madvice(ptr as *mut c_void, len, libc::MADV_DONTDUMP)
    })
    .map_err(|e| e.during(Operation::ExcludeFromCoreDumps))
}

/// Tells the kernel to zero this memory range in any forked child.
///
/// Without this, `fork()` gives the child a copy-on-write copy of the secret
/// page *without* the `mlock` — an unlocked, swappable copy in a process that
/// may not know it holds one. Uses `MADV_WIPEONFORK` (Linux 4.14+) or
/// `minherit(INHERIT_ZERO)` (FreeBSD).
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub fn mem_wipe_on_fork<T>(ptr: *mut T, len: usize) -> Result<(), MemoryError> {
    #[cfg(target_os = "linux")]
    {
        optional(&WIPE_ON_FORK_WORKED, (4, 14), || {
            #[cfg(memsafe_fault_injection)]
            fault::check(Operation::WipeOnFork)?;

            unix::madvice(ptr as *mut c_void, len, libc::MADV_WIPEONFORK)
        })
        .map_err(|e| e.during(Operation::WipeOnFork))
    }

    #[cfg(target_os = "freebsd")]
    {
        #[cfg(memsafe_fault_injection)]
        fault::check(Operation::WipeOnFork)?;

        unix::minherit(ptr, len, libc::INHERIT_ZERO).map_err(|e| e.during(Operation::WipeOnFork))
    }
}

/// Whether each optional protection has worked in this process yet.
#[cfg(target_os = "linux")]
static DONT_DUMP_WORKED: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "linux")]
static WIPE_ON_FORK_WORKED: AtomicBool = AtomicBool::new(false);

/// Applies a protection that older Linux kernels lack. Skips it only if the
/// kernel says "unknown option" (`EINVAL`), is older than `since`, and the
/// protection never worked in this process. Any other failure is returned.
#[cfg(target_os = "linux")]
fn optional(
    worked: &AtomicBool,
    since: (u32, u32),
    apply: impl FnOnce() -> Result<(), MemoryError>,
) -> Result<(), MemoryError> {
    match apply() {
        Ok(()) => {
            worked.store(true, Ordering::Relaxed);
            Ok(())
        }
        Err(e)
            if e.inner().raw_os_error() == Some(libc::EINVAL)
                && !worked.load(Ordering::Relaxed)
                && kernel_older_than(since) =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Whether the running kernel is older than `since`. Unknown counts as newer.
#[cfg(target_os = "linux")]
fn kernel_older_than(since: (u32, u32)) -> bool {
    #[cfg(memsafe_fault_injection)]
    if let Some(version) = fault::pretended_kernel() {
        return version < since;
    }

    // SAFETY: an all-zero `utsname` is valid; `uname` only writes into it.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } != 0 {
        return false;
    }
    // SAFETY: `uname` NUL-terminates `release`.
    let release = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) };
    release
        .to_str()
        .ok()
        .and_then(kernel_version)
        .is_some_and(|version| version < since)
}

/// `"3.10.0-1160.el7.x86_64"` → `(3, 10)`.
#[cfg(target_os = "linux")]
fn kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut numbers = release.split(|c: char| !c.is_ascii_digit());
    Some((numbers.next()?.parse().ok()?, numbers.next()?.parse().ok()?))
}

#[cfg(all(test, target_os = "linux"))]
mod kernel_version_tests {
    use super::kernel_version;

    #[test]
    fn parses_major_and_minor() {
        assert_eq!(kernel_version("3.10.0-1160.el7.x86_64"), Some((3, 10)));
        assert_eq!(kernel_version("6.8.0-45-generic"), Some((6, 8)));
        assert_eq!(kernel_version("4.4.0-19041-Microsoft"), Some((4, 4)));
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(kernel_version(""), None);
        assert_eq!(kernel_version("5"), None);
        assert_eq!(kernel_version("linux"), None);
    }
}

/// A failed OS call must name its step.
#[cfg(test)]
mod operation_tests {
    use super::mem_readonly;
    use crate::error::Operation;

    /// A never-mapped address. FreeBSD's `mprotect` succeeds on the zero page,
    /// so use the top page there.
    fn unmapped() -> *mut u8 {
        #[cfg(target_os = "freebsd")]
        {
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
            (usize::MAX & !(page - 1)) as *mut u8
        }
        #[cfg(not(target_os = "freebsd"))]
        {
            std::ptr::null_mut()
        }
    }

    #[test]
    fn failed_protect_is_labelled_protect() {
        let err = mem_readonly(unmapped(), 4096).unwrap_err();
        assert_eq!(err.operation(), Some(Operation::Protect), "{err}");
    }
}

/// Guards the dirty-page tests: a fresh locked page must really arrive dirty.
#[cfg(all(test, memsafe_dirty_pages))]
mod dirty_page_tests {
    use super::{DIRTY_PAGE_BYTE, mem_alloc, mem_dealloc, mem_lock, mem_unlock};

    #[test]
    fn simulated_dirty_page_is_really_dirty() {
        let len = 4096 + 1;
        let ptr: *mut u8 = mem_alloc(len).unwrap();
        mem_lock(ptr, len).unwrap();
        let page = unsafe { std::slice::from_raw_parts(ptr, len) };
        assert!(page.iter().all(|&b| b == DIRTY_PAGE_BYTE));
        mem_unlock(ptr, len).unwrap();
        mem_dealloc(ptr, len).unwrap();
    }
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

/// Drop must hand the address space back. `MEM_DECOMMIT` leaves the region
/// reserved, so `VirtualQuery` would still report `MEM_RESERVE` here.
#[cfg(all(windows, test))]
mod tests {
    use winapi::um::memoryapi::VirtualQuery;
    use winapi::um::winnt::{MEM_FREE, MEMORY_BASIC_INFORMATION};

    #[test]
    fn drop_releases_the_reservation() {
        let mut secret = crate::Secret::<32>::new_with(|buf| buf[0] = 0xAB).unwrap();
        let addr = {
            let view = secret.read().unwrap();
            view.as_ptr() as *const winapi::ctypes::c_void
        };
        drop(secret);

        let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let written = unsafe { VirtualQuery(addr, &mut info, std::mem::size_of_val(&info)) };
        assert_ne!(written, 0, "VirtualQuery failed");
        assert_eq!(
            info.State, MEM_FREE,
            "dropped secret must release its reservation"
        );
    }
}
