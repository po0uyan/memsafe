//! A dirty page from the kernel must never leak into a secret.
//!
//! Runs only with `RUSTFLAGS="--cfg memsafe_dirty_pages" cargo test`, which
//! fills new pages with junk.
#![cfg(memsafe_dirty_pages)]

use memsafe::Secret;

/// Junk byte, as `ffi::DIRTY_PAGE_BYTE`.
const DIRTY: u8 = 0xA5;

/// `init` must see only zeros, at every size.
#[test]
fn init_sees_only_zeros() {
    fn check<const N: usize>() {
        let mut seen_dirty = None;
        let secret = Secret::<N>::new_with(|buf| {
            seen_dirty = buf.iter().position(|&b| b != 0);
        })
        .unwrap();
        drop(secret);
        assert_eq!(
            seen_dirty, None,
            "Secret::<{N}>: init saw a non-zero byte at that offset"
        );
    }
    check::<1>();
    check::<31>();
    check::<4096>();
    check::<{ 3 * 4096 + 5 }>();
}

/// A 20-byte password in a 64-byte secret: the other 44 bytes must be zero.
#[test]
fn partial_init_leaves_a_zero_tail() {
    let password = b"correct-horse-batter";
    let mut secret = Secret::<64>::new_with(|buf| buf[..20].copy_from_slice(password)).unwrap();
    let view = secret.read().unwrap();
    assert_eq!(&view[..20], password);
    assert!(
        view[20..].iter().all(|&b| b == 0),
        "tail holds stale bytes: {:?}",
        &view[20..]
    );
    assert!(!view.contains(&DIRTY));
}

/// A short `from_bytes` source: the rest of the buffer must be zero.
#[test]
fn from_bytes_short_source_leaves_a_zero_tail() {
    let source = vec![7u8; 20];
    let mut secret = Secret::<64>::from_bytes(source).unwrap();
    let view = secret.read().unwrap();
    assert!(view[..20].iter().all(|&b| b == 7));
    assert!(view[20..].iter().all(|&b| b == 0));
}

/// `new_with(|_| {})` must give an all-zero secret.
#[test]
fn empty_init_gives_an_all_zero_secret() {
    let mut secret = Secret::<128>::new_with(|_| {}).unwrap();
    assert!(secret.read().unwrap().iter().all(|&b| b == 0));
}

/// Zeroing runs before `init`, so it must never overwrite what `init` wrote.
#[test]
fn zeroing_never_clobbers_what_init_wrote() {
    let mut secret = Secret::<4096>::new_with(|buf| {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i % 251) as u8 + 1;
        }
    })
    .unwrap();
    let view = secret.read().unwrap();
    assert!(
        view.iter()
            .enumerate()
            .all(|(i, &b)| b == (i % 251) as u8 + 1)
    );
}
