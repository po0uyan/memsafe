use std::ops::{Deref, DerefMut};

#[cfg(unix)]
use crate::ffi::mem_noaccess;

#[cfg(target_os = "linux")]
use crate::ffi::mem_no_dump;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use crate::ffi::mem_wipe_on_fork;

use crate::{
    MemoryError,
    ffi::{mem_alloc, mem_dealloc, mem_lock, mem_readonly, mem_readwrite, mem_unlock},
    ptr_ops::{ptr_deref, ptr_deref_mut, ptr_drop_in_place, ptr_fill_zero, secure_zero},
};

// No `Debug`: this crate withholds `Debug` from every type that participates
// in handling secret memory, so nothing about the page (not even its address)
// can leak through a formatting macro.
pub struct Cell<T> {
    ptr: *mut T,
}

/// Tracks how far `Cell` construction has progressed. Construction is strictly
/// linear:
///
/// 1. `mem_alloc` succeeds          → `Allocated`
/// 2. `mem_lock`  succeeds          → `Locked`
/// 3. value is written to the page  → `Written` (page must be wiped on rollback)
// `PartialState` deliberately does not derive `Debug`: this crate withholds
// `Debug` from any type that participates in handling secret memory, so that
// a stray `dbg!` or `{:?}` cannot leak state information to logs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PartialState {
    Allocated,
    Locked,
    Written,
}

/// RAII guard for a partially-constructed protected page.
///
/// While `Cell::new` / `Cell::new_with` walk through their fallible setup
/// steps, this guard owns the page. If any step returns `Err`, or if a
/// caller-provided `init` closure panics, the guard's `Drop` rolls back
/// exactly the partial state that was reached — including wiping the page
/// when a secret has already been written into it.
///
/// On a successful build, [`PartialCell::disarm`] uses `mem::forget` to
/// suppress cleanup so the live `Cell` takes ownership of the page.
///
/// Rollback is intentionally best-effort: each syscall is invoked through
/// `let _ = ...` rather than `?` or `.unwrap()`. Construction has already
/// failed by the time we get here, and amplifying that failure into a
/// panic-during-drop (which aborts the process if a panic is already
/// unwinding) serves no one.
struct PartialCell<T> {
    ptr: *mut T,
    len: usize,
    state: PartialState,
}

impl<T> PartialCell<T> {
    fn new(ptr: *mut T, len: usize) -> Self {
        Self {
            ptr,
            len,
            state: PartialState::Allocated,
        }
    }

    fn mark_locked(&mut self) {
        debug_assert!(self.state == PartialState::Allocated);
        self.state = PartialState::Locked;
    }

    fn mark_written(&mut self) {
        debug_assert!(self.state == PartialState::Locked);
        self.state = PartialState::Written;
    }

    /// Suppress cleanup and return the raw pointer. Call exactly once after
    /// every fallible setup step has succeeded.
    fn disarm(self) -> *mut T {
        let ptr = self.ptr;
        std::mem::forget(self);
        ptr
    }
}

impl<T> Drop for PartialCell<T> {
    fn drop(&mut self) {
        // Declared first so it runs last, and still runs if `T::drop`
        // below panics. Only `munlock` what was locked. The mapping always
        // exists: `Allocated` is the entry condition for a `PartialCell`.
        let _release = ReleaseOnExit {
            ptr: self.ptr,
            len: self.len,
            locked: matches!(self.state, PartialState::Locked | PartialState::Written),
        };
        // If a `T` has been written into the page, drop it and zero the
        // bytes before unmapping. The page is RW at this point in the
        // construction sequence (we haven't yet called the final mprotect
        // that lowers privilege); a defensive `mem_readwrite` covers the
        // pathological case where some intermediate step left the page
        // in a non-RW state.
        if self.state == PartialState::Written {
            let _ = mem_readwrite(self.ptr, self.len);
            // Zeroes the page when this block ends, even by unwinding.
            let _wipe = WipeOnExit(self.ptr);
            // `*self.ptr` holds a valid `T` written by `Cell::new`'s
            // byte copy or `Cell::new_with`'s `init` closure. The page
            // is RW (or has just been re-set RW above).
            ptr_drop_in_place(self.ptr);
        }
    }
}

/// Zeroes `*ptr` when dropped, so the wipe also happens when a panicking
/// `T::drop` unwinds through the code that owns this guard.
struct WipeOnExit<T>(*mut T);

impl<T> Drop for WipeOnExit<T> {
    fn drop(&mut self) {
        ptr_fill_zero(self.0);
    }
}

/// Unlocks (if `locked`) and unmaps the page when dropped, so the page is
/// released even when a panicking `T::drop` unwinds past the normal path.
/// Best-effort, like the rest of the teardown: drop must not panic.
struct ReleaseOnExit<T> {
    ptr: *mut T,
    len: usize,
    locked: bool,
}

impl<T> Drop for ReleaseOnExit<T> {
    fn drop(&mut self) {
        if self.locked {
            let _ = mem_unlock(self.ptr, self.len);
        }
        let _ = mem_dealloc(self.ptr, self.len);
    }
}

impl<T> Cell<T> {
    pub fn new(mut value: T) -> Result<Cell<T>, MemoryError> {
        let len = std::mem::size_of::<T>();
        if len == 0 {
            return Err(MemoryError::from(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "zero-sized values cannot be placed in protected memory",
            )));
        }
        // `mem_alloc` only guarantees page alignment. A more strictly
        // aligned `T` would sit at a misaligned address, and every `&T`
        // handed out by the guards would be UB.
        if std::mem::align_of::<T>() > crate::ffi::alloc_alignment() {
            return Err(MemoryError::from(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "type alignment exceeds the page alignment of protected memory",
            )));
        }
        let ptr = mem_alloc(len)?;
        // From here on the page is owned by `guard`. Any `?` failure or
        // panic will roll back through `PartialCell::drop`.
        let mut guard = PartialCell::new(ptr, len);

        mem_lock(ptr, len)?;
        guard.mark_locked();

        #[cfg(target_os = "linux")]
        mem_no_dump(ptr, len)?;
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        mem_wipe_on_fork(ptr, len)?;

        // Copy `value`'s bytes into the protected page, `forget` it, then
        // wipe its original slot through a raw pointer taken up front.
        //
        // - The bytes must not be copied anywhere first: a copy in another
        //   stack slot could never be wiped. Rebinding `value` (e.g. in
        //   `ManuallyDrop`) makes exactly such a copy.
        // - `forget` must come *before* the wipe. It takes `value` by value,
        //   so after the wipe it would move an all-zero `T`: UB for any type
        //   with a niche (`String`, `Box`, `NonZero*`, ...). Before the wipe
        //   it moves a valid `T` and only suppresses its destructor.
        // - The wipe then writes to the moved-from slot, which is still
        //   allocated, and nothing reads it as a `T` afterwards.
        //
        // `Written` is marked right after the copy so a panic from here on
        // still wipes the page on rollback.
        let val_ptr = &mut value as *mut T;
        unsafe {
            std::ptr::copy_nonoverlapping(val_ptr as *const u8, ptr as *mut u8, len);
        }
        guard.mark_written();
        std::mem::forget(value);
        ptr_fill_zero(val_ptr);

        #[cfg(windows)]
        mem_readonly(ptr, len)?;
        #[cfg(unix)]
        mem_noaccess(ptr, len)?;

        Ok(Cell {
            ptr: guard.disarm(),
        })
    }

    pub fn low_priv(&mut self) -> Result<(), MemoryError> {
        // lowest privilege on windows
        #[cfg(windows)]
        let ret = self.read_only();

        // lowest privilege on unix
        #[cfg(unix)]
        let ret = self.no_access();

        ret
    }

    #[cfg(unix)]
    pub fn no_access(&mut self) -> Result<(), MemoryError> {
        mem_noaccess(self.ptr, std::mem::size_of::<T>())
    }

    pub fn read_only(&mut self) -> Result<(), MemoryError> {
        mem_readonly(self.ptr, std::mem::size_of::<T>())
    }

    pub fn read_write(&mut self) -> Result<(), MemoryError> {
        mem_readwrite(self.ptr, std::mem::size_of::<T>())
    }
}

impl<const N: usize> Cell<[u8; N]> {
    /// Allocate a protected `N`-byte page and let `init` fill it in place.
    ///
    /// The page is allocated, `mlock`'d, excluded from core dumps (Linux,
    /// FreeBSD), and zeroed **before** `init` runs. `init` writes the secret
    /// through `&mut [u8; N]` directly into the protected region — no stack
    /// temporary, no allocator detour.
    /// After `init` returns, the page is transitioned to its lowest-privilege
    /// state (`PROT_NONE` on Unix, `PAGE_READONLY` on Windows).
    ///
    /// If `init` panics, the unwinding runs the construction guard's `Drop`
    /// which volatile-zeros the page and releases all OS resources. The
    /// panic is then re-propagated unchanged.
    pub fn new_with<F>(init: F) -> Result<Self, MemoryError>
    where
        F: FnOnce(&mut [u8; N]),
    {
        let len = std::mem::size_of::<[u8; N]>();
        if len == 0 {
            return Err(MemoryError::from(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "zero-sized values cannot be placed in protected memory",
            )));
        }
        let ptr: *mut [u8; N] = mem_alloc(len)?;
        // From here on the page is owned by `guard`. Any `?` failure, or
        // a panic from `init`, will roll back through `PartialCell::drop`.
        let mut guard = PartialCell::new(ptr, len);

        mem_lock(ptr, len)?;
        guard.mark_locked();

        #[cfg(target_os = "linux")]
        mem_no_dump(ptr, len)?;
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        mem_wipe_on_fork(ptr, len)?;

        // Don't trust the kernel to zero new pages (FreeBSD EN-26:03).
        // SAFETY: fresh, writable allocation of `len` bytes; cast so the count is bytes.
        unsafe { std::ptr::write_bytes(ptr.cast::<u8>(), 0, len) };

        // Mark `Written` *before* invoking `init`: the closure may write
        // partial secret bytes and then panic. `[u8; N]` has trivial
        // `Drop`, so the guard's `drop_in_place` is a no-op; the
        // important effect is the volatile page-wipe on rollback.
        guard.mark_written();
        init(unsafe { &mut *ptr });

        #[cfg(windows)]
        mem_readonly(ptr, len)?;
        #[cfg(unix)]
        mem_noaccess(ptr, len)?;

        Ok(Cell {
            ptr: guard.disarm(),
        })
    }

    /// Encapsulate an owned byte source into a fresh protected page, then
    /// volatile-zero the source.
    ///
    /// All or nothing: on success the source is zeroed; on any error it is
    /// returned untouched, with the reason.
    pub fn from_bytes<T: AsMut<[u8]>>(mut bytes: T) -> Result<Self, (T, MemoryError)> {
        // `AsMut` is safe, so a later call may return a different slice.
        // Validate, copy, and wipe this one borrow.
        let slice = bytes.as_mut();
        let len = slice.len();
        let cell = if len > N {
            Err(MemoryError::from(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "byte slice exceeds buffer size",
            )))
        } else {
            Self::new_with(|page| {
                // SAFETY: `len <= N`; `page` is fresh, so it can't overlap `slice`.
                unsafe {
                    std::ptr::copy_nonoverlapping(slice.as_ptr(), page.as_mut_ptr(), len);
                }
            })
        };
        match cell {
            Ok(cell) => {
                secure_zero(slice);
                Ok(cell)
            }
            Err(e) => Err((bytes, e)),
        }
    }
}

impl<T> Deref for Cell<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        ptr_deref(self.ptr)
    }
}

impl<T> DerefMut for Cell<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        ptr_deref_mut(self.ptr)
    }
}

impl<T> Drop for Cell<T> {
    fn drop(&mut self) {
        let len = std::mem::size_of::<T>();
        // Fail secure: if the page can't be made writable it can't be wiped,
        // so leak it — still mapped, locked, and sealed — rather than return
        // a dirty page to the OS for reuse by the next allocation. This also
        // keeps drop from panicking, which would abort the process when a
        // panic is already unwinding.
        if mem_readwrite(self.ptr, len).is_err() {
            return;
        }
        // Teardown runs from guards so a panicking `T::drop` cannot skip it
        // and leave the secret mapped, writable and unwiped. Guards drop in
        // reverse order: wipe first, then unlock and unmap.
        let _release = ReleaseOnExit {
            ptr: self.ptr,
            len,
            locked: true,
        };
        let _wipe = WipeOnExit(self.ptr);
        ptr_drop_in_place(self.ptr);
    }
}
