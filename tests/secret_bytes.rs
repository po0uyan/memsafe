use memsafe::{SecretBytes, SecretPool};

#[test]
fn holds_any_length_and_remembers_it() {
    for len in [0, 1, 31, 4096, 70_000] {
        let secret = SecretBytes::new(vec![0xA5; len]);
        assert_eq!(secret.len(), len);
        assert_eq!(secret.is_empty(), len == 0);
        assert_eq!(secret.expose(), vec![0xA5; len]);
    }
}

#[test]
fn moving_a_secret_in_wipes_the_source() {
    let pool = SecretPool::reserve(1, 8);
    let mut source = *b"hunter2!";
    let secret = SecretBytes::new(&mut source[..]);
    assert_eq!(source, [0; 8]);
    assert_eq!(secret.expose(), b"hunter2!");

    let mut source = *b"hunter2!";
    let secret = pool.store(&mut source[..]);
    assert_eq!(source, [0; 8]);
    assert_eq!(secret.expose(), b"hunter2!");
}

#[test]
fn clones_share_one_copy() {
    let secret = SecretBytes::new(*b"shared");
    let clone = secret.clone();
    assert_eq!(secret.expose().as_ptr(), clone.expose().as_ptr());
    drop(secret);
    assert_eq!(clone.expose(), b"shared");
}

#[test]
fn pool_packs_secrets_next_to_each_other() {
    let pool = SecretPool::reserve(4, 32);
    let secrets: Vec<_> = (0..4).map(|i| pool.store([i; 32])).collect();
    let base = secrets[0].expose().as_ptr() as usize;
    for (i, secret) in secrets.iter().enumerate() {
        assert_eq!(secret.expose().as_ptr() as usize, base + i * 32);
        assert_eq!(secret.expose(), [i as u8; 32]);
    }
}

#[test]
fn a_freed_slot_is_reused_and_starts_zeroed() {
    let pool = SecretPool::reserve(1, 8);
    let first = pool.store(*b"12345678");
    let address = first.expose().as_ptr();
    drop(first);
    let second = pool.store_with(8, |buf| assert_eq!(buf, [0; 8]));
    assert_eq!(second.expose().as_ptr(), address);
}

/// Neither case may fail, and neither may disturb the secrets in the pool.
#[test]
fn what_does_not_fit_the_pool_gets_its_own_memory() {
    let pool = SecretPool::reserve(2, 8);
    let too_long = pool.store([1; 9]);
    let fits = [pool.store([2; 8]), pool.store([3; 8])];
    let no_slot_left = pool.store([4; 8]);
    assert_eq!(too_long.expose(), [1; 9]);
    assert_eq!(fits[0].expose(), [2; 8]);
    assert_eq!(fits[1].expose(), [3; 8]);
    assert_eq!(no_slot_left.expose(), [4; 8]);
}

#[test]
fn a_pool_nobody_could_map_still_stores() {
    // The first size overflows, to zero if it wrapped. The second is one byte
    // more than a slice may span, which a 32-bit process could still map.
    const HALF: usize = 1 << (usize::BITS - 1);
    for (slots, slot_len) in [(HALF, 2), (HALF, 1)] {
        let pool = SecretPool::reserve(slots, slot_len);
        assert!(!pool.is_locked());
        assert!(pool.protection_error().is_some());
        assert_eq!(pool.store([9; 2]).expose(), [9; 2]);
    }

    let pool = SecretPool::reserve(0, 0);
    assert_eq!(pool.store([9; 2]).expose(), [9; 2]);
    let pool = SecretPool::reserve(usize::MAX, 0);
    assert_eq!(pool.store([]).expose(), []);
}

#[test]
fn secrets_outlive_their_pool() {
    let pool = SecretPool::reserve(2, 8);
    let secret = pool.store(*b"12345678");
    drop(pool);
    assert_eq!(secret.expose(), b"12345678");
}

/// Threads store, share, read and drop in one small pool, so slots are reused
/// constantly and some secrets overflow it. Nobody may see another's bytes.
#[test]
fn threads_never_see_each_others_secrets() {
    let rounds = if cfg!(miri) { 5 } else { 500 };
    let pool = SecretPool::reserve(4, 32);
    std::thread::scope(|scope| {
        for id in 1..=8_u8 {
            let pool = pool.clone();
            scope.spawn(move || {
                for _ in 0..rounds {
                    let secret = pool.store_with(32, |buf| {
                        assert_eq!(buf, [0; 32]);
                        buf.fill(id);
                    });
                    let clone = secret.clone();
                    std::thread::yield_now();
                    drop(secret);
                    assert_eq!(clone.expose(), [id; 32]);
                }
            });
        }
    });
}

/// More than Windows lets a process lock by default. The request is refused,
/// the secret is not.
#[cfg(all(windows, not(miri)))]
#[test]
fn a_refused_lock_does_not_refuse_the_secret_on_windows() {
    let secret = SecretBytes::new_with(64 << 20, |buf| buf[..4].copy_from_slice(b"kept"));
    assert!(!secret.is_locked());
    assert!(secret.protection_error().is_some());
    assert_eq!(&secret.expose()[..4], b"kept");
}

#[cfg(all(unix, not(miri)))]
mod os {
    use super::*;

    /// True under the cross/qemu CI targets, where locking and `/proc` describe
    /// the emulator and not the program.
    fn emulated_kernel() -> bool {
        std::env::vars().any(|(k, _)| {
            k == "QEMU_LD_PREFIX"
                || k == "CROSS_RUNNER"
                || (k.starts_with("CARGO_TARGET_") && k.ends_with("_RUNNER"))
        })
    }

    /// With a locked-memory limit of zero every new lock is refused. Secrets
    /// must keep working, and a pool reserved before that must stay locked.
    ///
    /// Runs in a child process, because the limit is process-wide.
    #[test]
    fn a_refused_lock_does_not_refuse_the_secret() {
        const CHILD: &str = "MEMSAFE_NO_LOCK_CHILD";
        // Proves the child ran this test: a filter that matches nothing exits
        // with 0.
        const DONE: i32 = 42;
        if emulated_kernel() {
            eprintln!("skipping: qemu does not enforce the locked-memory limit");
            return;
        }
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["os::a_refused_lock_does_not_refuse_the_secret", "--exact"])
                .arg("--nocapture")
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(DONE), "child failed: {status}");
            return;
        }

        let early = SecretPool::reserve(4, 32);
        assert!(early.is_locked(), "{:?}", early.protection_error());

        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &none) },
            0,
            "{}",
            std::io::Error::last_os_error()
        );
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: root may lock memory whatever the limit");
            std::process::exit(DONE);
        }

        let single = SecretBytes::new(*b"single");
        assert!(!single.is_locked());
        assert!(single.protection_error().is_some());
        assert_eq!(single.expose(), b"single");

        let late = SecretPool::reserve(4, 32);
        assert!(!late.is_locked());
        assert!(late.protection_error().is_some());
        let pooled = late.store(*b"pooled");
        assert!(!pooled.is_locked());
        assert_eq!(pooled.expose(), b"pooled");

        let secret = early.store(*b"early");
        assert!(secret.is_locked());
        assert!(secret.protection_error().is_none());
        assert_eq!(secret.expose(), b"early");
        eprintln!("checked: locks refused, secrets kept");
        std::process::exit(DONE);
    }

    /// Ask the kernel, not the crate: `is_locked` must match what
    /// `/proc/self/smaps` says about the page.
    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_confirms_the_protections() {
        if emulated_kernel() {
            eprintln!("skipping: /proc maps under qemu describe the emulator");
            return;
        }
        let pool = SecretPool::reserve(4, 32);
        let long = SecretBytes::new([3; 20_000]);
        for secret in [SecretBytes::new([1; 32]), pool.store([2; 32]), long] {
            assert!(secret.is_locked(), "{:?}", secret.protection_error());
            assert!(secret.protection_error().is_none());
            // The last byte too: every page must be covered, not only the first.
            let bytes = secret.expose().as_ptr_range();
            for addr in [bytes.start as usize, bytes.end as usize - 1] {
                let flags = vm_flags(addr);
                for flag in ["lo", "dd", "wf"] {
                    assert!(flags.iter().any(|f| f == flag), "no `{flag}` in {flags:?}");
                }
            }
        }
    }

    /// `VmFlags` of the mapping that contains `addr`.
    #[cfg(target_os = "linux")]
    fn vm_flags(addr: usize) -> Vec<String> {
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut inside = false;
        for line in smaps.lines() {
            let range = line.split(' ').next().and_then(|r| r.split_once('-'));
            if let Some((start, end)) = range {
                if let (Ok(start), Ok(end)) = (
                    usize::from_str_radix(start, 16),
                    usize::from_str_radix(end, 16),
                ) {
                    inside = (start..end).contains(&addr);
                }
            }
            if let (true, Some(flags)) = (inside, line.strip_prefix("VmFlags:")) {
                return flags.split_whitespace().map(String::from).collect();
            }
        }
        panic!("{addr:#x} is not mapped");
    }
}
