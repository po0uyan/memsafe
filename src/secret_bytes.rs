//! Best-effort protected memory: [`SecretBytes`] and [`SecretPool`].

use std::alloc::Layout;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[cfg(target_os = "linux")]
use crate::ffi::{mem_no_dump, mem_wipe_on_fork};
use crate::{
    MemoryError,
    ffi::{mem_alloc, mem_dealloc, mem_lock, mem_unlock},
    ptr_ops::secure_zero,
};

/// Memory protected as far as the OS allowed.
///
/// A region never wipes itself: every secret stored in it wipes its own bytes
/// before letting go of the region.
struct Region {
    ptr: NonNull<u8>,
    len: usize,
    backing: Backing,
    /// The first protection the OS refused.
    refusal: Option<MemoryError>,
}

enum Backing {
    /// Pages of its own, from `mem_alloc`.
    Mapped { locked: bool },
    /// The ordinary heap, for when the OS has no pages to give.
    Heap,
}

// SAFETY: a region is plain memory with no thread affinity. It hands out only
// its address; `Inner` upholds the aliasing rules for the bytes behind it.
unsafe impl Send for Region {}
unsafe impl Sync for Region {}

impl Region {
    /// Map `len` bytes and apply every protection the OS grants. Fails only if
    /// the mapping itself does.
    fn map(len: usize) -> Result<Self, MemoryError> {
        // The most a slice or a pointer offset may span. A 32-bit process can
        // map more than that.
        if len > isize::MAX as usize {
            return Err(MemoryError::from(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "a region cannot be larger than isize::MAX bytes",
            )));
        }
        let ptr: *mut u8 = mem_alloc(len)?;
        let ptr = NonNull::new(ptr)
            .ok_or_else(|| MemoryError::from(std::io::Error::other("mapped the null page")))?;

        let lock = mem_lock(ptr.as_ptr(), len);
        let locked = lock.is_ok();
        let refusal = lock.err();
        // Worth having even when the lock was refused.
        #[cfg(target_os = "linux")]
        let refusal = {
            let no_dump = mem_no_dump(ptr.as_ptr(), len).err();
            let wipe_on_fork = mem_wipe_on_fork(ptr.as_ptr(), len).err();
            refusal.or(no_dump).or(wipe_on_fork)
        };

        Ok(Self {
            ptr,
            len,
            backing: Backing::Mapped { locked },
            refusal,
        })
    }

    /// Take `len` bytes from the ordinary heap, because of `refusal`.
    fn heap(len: usize, refusal: MemoryError) -> Self {
        let layout = Self::heap_layout(len);
        // SAFETY: callers pass a non-zero `len`, so the layout is not empty.
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        let Some(ptr) = NonNull::new(ptr) else {
            std::alloc::handle_alloc_error(layout)
        };
        Self {
            ptr,
            len,
            backing: Backing::Heap,
            refusal: Some(refusal),
        }
    }

    fn heap_layout(len: usize) -> Layout {
        Layout::array::<u8>(len).expect("a secret is no larger than isize::MAX bytes")
    }

    fn is_locked(&self) -> bool {
        matches!(self.backing, Backing::Mapped { locked: true })
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        let ptr = self.ptr.as_ptr();
        match self.backing {
            // Best-effort, like the rest of the crate's teardown: drop must
            // not panic.
            Backing::Mapped { locked } => {
                if locked {
                    let _ = mem_unlock(ptr, self.len);
                }
                let _ = mem_dealloc(ptr, self.len);
            }
            // SAFETY: `heap` allocated `ptr` with this same layout.
            Backing::Heap => unsafe { std::alloc::dealloc(ptr, Self::heap_layout(self.len)) },
        }
    }
}

/// Secret bytes that are locked in RAM when the OS allows it, and still usable
/// when it doesn't.
///
/// Made for long-running programs that hold secrets on behalf of others: agents,
/// vaults, daemons, desktop apps. Compared with [`Secret`](crate::Secret):
///
/// | | `Secret<N>` | `SecretBytes` |
/// |---|---|---|
/// | The OS refuses a protection | construction fails | works, and reports it |
/// | Between uses | sealed (`PROT_NONE` on Unix) | **readable** by this process |
/// | Reading | `&mut self`, two syscalls, can fail | `&self`, free, cannot fail |
/// | Failed re-seal | aborts the process | nothing to re-seal |
/// | Sharing | one owner | `Clone` and `Sync`, one copy of the bytes |
/// | Length | fixed `N` | whatever you stored |
///
/// Use `Secret<N>` when running without protection is worse than not running.
/// Use `SecretBytes` when refusing to run is not an option.
///
/// The bytes are wiped when the last clone is dropped. On Linux they are also
/// left out of core dumps.
///
/// **A program that forks to become a daemon must create its secrets and pools
/// after the fork.** A child process does not inherit the lock, although
/// [`is_locked`](Self::is_locked) still says `true` there. On Linux the child
/// sees zeros instead of the secret; on other Unixes it gets a copy.
///
/// # Examples
///
/// ```
/// use memsafe::SecretBytes;
///
/// let password = String::from("correct horse");
/// let secret = SecretBytes::new(password.into_bytes()); // the original is wiped
///
/// if let Some(err) = secret.protection_error() {
///     eprintln!("continuing with less protection: {err}");
/// }
///
/// // Clones share one copy of the bytes, across threads too.
/// let shared = secret.clone();
/// std::thread::spawn(move || assert_eq!(shared.expose(), b"correct horse"))
///     .join()
///     .unwrap();
/// ```
///
/// Each `SecretBytes` takes at least one page of the locked-memory limit. To
/// hold many, use a [`SecretPool`].
///
/// # Formatting is a compile-time error
///
/// ```compile_fail
/// let secret = memsafe::SecretBytes::new(vec![1, 2, 3]);
/// println!("{:?}", secret); // does not compile: `SecretBytes` is not `Debug`
/// ```
#[derive(Clone)]
pub struct SecretBytes(Arc<Inner>);

/// The only owner of `len` bytes at `ptr`.
struct Inner {
    ptr: NonNull<u8>,
    len: usize,
    home: Home,
}

/// What keeps an [`Inner`]'s bytes allocated.
enum Home {
    Own(Region),
    Slot { pool: Arc<PoolInner>, index: usize },
}

// SAFETY: the bytes are written only while `Inner` has a single owner: by
// `SecretBytes::build` before it is shared, and by `Drop` after the last clone
// is gone. In between they are only read.
unsafe impl Send for Inner {}
unsafe impl Sync for Inner {}

impl Inner {
    fn region(&self) -> Option<&Region> {
        match &self.home {
            Home::Own(region) => Some(region),
            Home::Slot { pool, .. } => pool.region.as_ref().ok(),
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        // SAFETY: `ptr` is valid for `len` bytes until `home` is dropped, after
        // this body, and no clone is left to be reading them.
        secure_zero(unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) });
        // Only a wiped slot goes back to the pool.
        if let Home::Slot { pool, index } = &self.home {
            pool.slots().freed.push(*index);
        }
    }
}

impl SecretBytes {
    /// Move `source` into protected memory and wipe the original.
    ///
    /// Only the bytes exposed by [`AsMut::as_mut`] are wiped: not the spare
    /// capacity of a `Vec`, nor copies left behind when it grew.
    /// [`SecretBytes::new_with`] avoids both. An array is `Copy`, so pass
    /// `&mut array`: passing it by value wipes only the copy.
    pub fn new<T: AsMut<[u8]>>(mut source: T) -> Self {
        // `AsMut` is safe, so a later call may return a different slice.
        // Measure, copy, and wipe this one borrow.
        let source = source.as_mut();
        Self::new_with(source.len(), |buf| move_bytes(source, buf))
    }

    /// Have `init` write a secret of `len` bytes straight into protected
    /// memory, so it never exists anywhere else. The buffer starts zeroed.
    ///
    /// If `init` panics, whatever it wrote is wiped.
    ///
    /// # Panics
    ///
    /// Panics if `len` is more than `isize::MAX`, and aborts if memory runs
    /// out, like `Vec`. Limit a length that comes from outside the program.
    pub fn new_with<F: FnOnce(&mut [u8])>(len: usize, init: F) -> Self {
        // An empty mapping is an error, so even an empty secret takes a byte.
        let size = len.max(1);
        let region = Region::map(size).unwrap_or_else(|err| Region::heap(size, err));
        // SAFETY: `region` spans at least `len` bytes and is used only here.
        unsafe { Self::build(region.ptr, len, Home::Own(region), init) }
    }

    /// # Safety
    ///
    /// `ptr` must be valid for `len` bytes that nothing else uses, for as long
    /// as `home` lives.
    unsafe fn build<F: FnOnce(&mut [u8])>(
        ptr: NonNull<u8>,
        len: usize,
        home: Home,
        init: F,
    ) -> Self {
        // Built before `init` runs, so a panic in it wipes and frees the bytes.
        let inner = Inner { ptr, len, home };
        // SAFETY: the caller gives `inner` sole use of these bytes, and it has
        // not been shared yet.
        let buf = unsafe {
            // Not every kernel can be trusted to hand out zeroed pages.
            ptr.write_bytes(0, len);
            std::slice::from_raw_parts_mut(ptr.as_ptr(), len)
        };
        init(buf);
        Self(Arc::new(inner))
    }

    /// The secret itself. Don't keep copies of it.
    ///
    /// **Timing note:** comparing secrets with `==` can leak them through
    /// timing. Use a constant-time comparison, such as the `subtle` crate's
    /// `ct_eq`.
    pub fn expose(&self) -> &[u8] {
        // SAFETY: valid and initialized for as long as `self.0` lives, and
        // never written while it is shared.
        unsafe { std::slice::from_raw_parts(self.0.ptr.as_ptr(), self.0.len) }
    }

    /// Length of the secret in bytes.
    pub fn len(&self) -> usize {
        self.0.len
    }

    /// Whether the secret is zero bytes long.
    pub fn is_empty(&self) -> bool {
        self.0.len == 0
    }

    /// Whether the secret was locked in RAM, and so kept out of swap, when its
    /// memory was reserved. Not valid in a forked child.
    pub fn is_locked(&self) -> bool {
        self.0.region().is_some_and(Region::is_locked)
    }

    /// The first protection the OS refused for this secret, or `None` if it
    /// granted everything memsafe asks for on this platform. Not valid in a
    /// forked child.
    ///
    /// Can be `Some` for a locked secret, when only a Linux extra (core-dump
    /// exclusion or fork wiping) was refused.
    pub fn protection_error(&self) -> Option<&MemoryError> {
        self.0.region().and_then(|region| region.refusal.as_ref())
    }
}

fn move_bytes(source: &mut [u8], dest: &mut [u8]) {
    dest.copy_from_slice(source);
    secure_zero(source);
}

/// One protected region that holds many [`SecretBytes`].
///
/// The OS limits how much memory a process may lock, sometimes to 64 KiB, and
/// a secret in a page of its own uses up 4 or 16 KiB of that. A pool packs
/// secrets side by side. It also asks for the lock once, when it is created:
/// reserve it at startup, and a secret stored in a slot later cannot be refused
/// the lock.
///
/// A secret that is longer than a slot, or that arrives when every slot is
/// taken, gets a page of its own, exactly like [`SecretBytes::new`]. That page
/// can be refused the lock even if the pool is locked, so check the secret's
/// own [`SecretBytes::protection_error`]. Dropping a secret wipes its slot and frees it for the
/// next one. The region itself lives until the pool and all its secrets are
/// gone. Clones of a pool are the same pool.
///
/// # Examples
///
/// ```
/// use memsafe::SecretPool;
///
/// // At startup: room for 64 secrets of up to 128 bytes, 8 KiB in total.
/// let pool = SecretPool::reserve(64, 128);
/// if let Some(err) = pool.protection_error() {
///     eprintln!("secrets will have less protection: {err}");
/// }
///
/// // Later, whenever a secret arrives:
/// let key = pool.store(vec![7_u8; 32]);
/// assert_eq!(key.expose(), [7; 32]);
/// ```
#[derive(Clone)]
pub struct SecretPool(Arc<PoolInner>);

struct PoolInner {
    /// The error if the OS had no pages to give. Such a pool hands out no
    /// slots.
    region: Result<Region, MemoryError>,
    slot_len: usize,
    slots: Mutex<Slots>,
}

/// Which slots are free. A slot is wiped before it is freed.
struct Slots {
    count: usize,
    /// Slots from this one up have never been used.
    unused: usize,
    /// Slots used before, and free again.
    freed: Vec<usize>,
}

impl Slots {
    fn take(&mut self) -> Option<usize> {
        self.freed.pop().or_else(|| {
            let index = self.unused;
            (index < self.count).then(|| {
                self.unused += 1;
                index
            })
        })
    }
}

impl PoolInner {
    fn slots(&self) -> MutexGuard<'_, Slots> {
        // Nothing that runs under this lock can leave it half-done by
        // panicking.
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl SecretPool {
    /// Reserve and lock room for `slots` secrets of up to `slot_len` bytes.
    ///
    /// If the OS refuses the lock, secrets are still packed into
    /// the pool, unlocked, and each reports it.
    pub fn reserve(slots: usize, slot_len: usize) -> Self {
        // An overflowing size saturates to one `Region::map` refuses.
        let region = Region::map(slots.saturating_mul(slot_len).max(1));
        let slots = Slots {
            count: slots,
            unused: 0,
            freed: Vec::new(),
        };
        Self(Arc::new(PoolInner {
            region,
            slot_len,
            slots: Mutex::new(slots),
        }))
    }

    /// Move `source` into the pool and wipe the original, with the same limits
    /// as [`SecretBytes::new`].
    pub fn store<T: AsMut<[u8]>>(&self, mut source: T) -> SecretBytes {
        let source = source.as_mut();
        self.store_with(source.len(), |buf| move_bytes(source, buf))
    }

    /// Have `init` write a secret of `len` bytes straight into the pool. Works,
    /// and panics, like [`SecretBytes::new_with`].
    pub fn store_with<F: FnOnce(&mut [u8])>(&self, len: usize, init: F) -> SecretBytes {
        match self.take_slot(len) {
            // SAFETY: `take_slot` gives us sole use of a slot of at least
            // `len` bytes, until `home` is dropped.
            Some((ptr, home)) => unsafe { SecretBytes::build(ptr, len, home, init) },
            None => SecretBytes::new_with(len, init),
        }
    }

    fn take_slot(&self, len: usize) -> Option<(NonNull<u8>, Home)> {
        let region = self.0.region.as_ref().ok()?;
        if len > self.0.slot_len {
            return None;
        }
        let index = self.0.slots().take()?;
        // SAFETY: `index` is below the slot count, so the whole slot is inside
        // the region.
        let ptr = unsafe { region.ptr.add(index * self.0.slot_len) };
        let pool = Arc::clone(&self.0);
        Some((ptr, Home::Slot { pool, index }))
    }

    /// Whether the pool was locked in RAM, and so kept out of swap, when it was
    /// reserved. Not valid in a forked child.
    pub fn is_locked(&self) -> bool {
        self.0.region.as_ref().is_ok_and(Region::is_locked)
    }

    /// The first protection the OS refused for the pool, or `None` if it granted
    /// everything memsafe asks for on this platform. See [`SecretBytes::protection_error`].
    pub fn protection_error(&self) -> Option<&MemoryError> {
        match &self.0.region {
            Ok(region) => region.refusal.as_ref(),
            Err(err) => Some(err),
        }
    }
}

/// Paths no integration test can reach: the OS running out of pages, and what
/// a freed slot holds.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heap_fallback_holds_the_secret_and_reports_why() {
        let refusal = MemoryError::from(std::io::Error::other("no pages"));
        let region = Region::heap(4, refusal);
        let init = |buf: &mut [u8]| {
            assert_eq!(buf, [0; 4], "the buffer must start zeroed");
            buf.copy_from_slice(b"heap");
        };
        // SAFETY: the region is 4 bytes long and used only here.
        let secret = unsafe { SecretBytes::build(region.ptr, 4, Home::Own(region), init) };
        assert_eq!(secret.expose(), b"heap");
        assert!(!secret.is_locked());
        let err = secret.protection_error().expect("the refusal is reported");
        assert!(err.to_string().contains("no pages"));
    }

    fn slot_bytes(pool: &SecretPool, index: usize) -> &[u8] {
        let region = pool.0.region.as_ref().ok().unwrap();
        let len = pool.0.slot_len;
        // SAFETY: the tests read a slot only while no one is writing to it.
        unsafe { std::slice::from_raw_parts(region.ptr.add(index * len).as_ptr(), len) }
    }

    #[test]
    fn a_slot_is_wiped_when_its_last_clone_goes() {
        let pool = SecretPool::reserve(2, 8);
        let first = pool.store(*b"12345678");
        let second = first.clone();
        drop(first);
        assert_eq!(slot_bytes(&pool, 0), b"12345678", "one clone is left");
        drop(second);
        assert_eq!(slot_bytes(&pool, 0), [0; 8]);
    }

    #[test]
    fn a_panicking_init_wipes_and_frees_the_slot() {
        let pool = SecretPool::reserve(1, 8);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pool.store_with(8, |buf| {
                buf.fill(0xAB);
                panic!("init failed");
            })
        }));
        assert!(result.is_err());
        assert_eq!(slot_bytes(&pool, 0), [0; 8]);
        let next = pool.store(*b"12345678");
        assert_eq!(slot_bytes(&pool, 0), next.expose(), "the slot is reused");
    }
}
