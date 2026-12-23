//! Every protection step must fail closed.
//!
//! Runs only with `RUSTFLAGS="--cfg memsafe_fault_injection" cargo test`,
//! which lets a test make one step fail once on the current thread.
#![cfg(memsafe_fault_injection)]

use memsafe::error::Operation;
use memsafe::fault_injection::fail_next;
use memsafe::{MemSafe, Secret};

/// Steps that run before `init` on this platform.
fn steps_before_init() -> Vec<Operation> {
    let mut steps = vec![Operation::Allocate, Operation::Lock];
    if cfg!(target_os = "linux") {
        steps.push(Operation::ExcludeFromCoreDumps);
    }
    if cfg!(any(target_os = "linux", target_os = "freebsd")) {
        steps.push(Operation::WipeOnFork);
    }
    steps
}

/// A failed step must return an error naming it, and `init` must not run.
/// A failed seal (after `init`) must return an error too.
#[test]
fn every_construction_step_fails_closed() {
    for step in steps_before_init() {
        fail_next(step);
        let mut init_ran = false;
        let err = Secret::<32>::new_with(|_| init_ran = true)
            .err()
            .unwrap_or_else(|| panic!("a secret was handed out although {step:?} failed"));
        assert_eq!(err.operation(), Some(step), "{err}");
        assert!(!init_ran, "init ran although {step:?} failed");
    }

    fail_next(Operation::Protect);
    let err = Secret::<32>::new_with(|_| {})
        .err()
        .expect("a secret was handed out although sealing failed");
    assert_eq!(err.operation(), Some(Operation::Protect), "{err}");
}

/// An injected failure fires once.
#[test]
fn an_injected_failure_happens_once() {
    fail_next(Operation::Lock);
    assert!(Secret::<32>::new_with(|_| {}).is_err());
    assert!(Secret::<32>::new_with(|_| {}).is_ok());
}

/// `from_bytes` must return the source untouched, whichever step fails.
#[test]
fn from_bytes_returns_the_source_untouched_on_every_failure() {
    let mut steps = steps_before_init();
    steps.push(Operation::Protect);
    for step in steps {
        fail_next(step);
        match Secret::<32>::from_bytes(vec![7u8; 32]) {
            Ok(_) => panic!("a secret was handed out although {step:?} failed"),
            Err((source, err)) => {
                assert_eq!(err.operation(), Some(step), "{err}");
                assert_eq!(
                    source,
                    vec![7u8; 32],
                    "source changed although {step:?} failed"
                );
            }
        }
    }
}

/// `TryFrom<String>` gives back the original string, not a zeroed one.
#[test]
fn try_from_string_returns_the_original_on_failure() {
    fail_next(Operation::Protect);
    let result: Result<Secret<32>, _> = String::from("correct-horse").try_into();
    match result {
        Ok(_) => panic!("a secret was handed out although sealing failed"),
        Err((original, err)) => {
            assert_eq!(original, "correct-horse");
            assert_eq!(err.operation(), Some(Operation::Protect), "{err}");
        }
    }
}

/// A failed unseal returns an error and leaves the secret intact.
#[test]
fn failed_unseal_keeps_the_secret() {
    let mut secret = Secret::<32>::new_with(|buf| buf.fill(0x42)).unwrap();

    fail_next(Operation::Protect);
    let err = secret
        .read()
        .err()
        .expect("read must fail when unsealing fails");
    assert_eq!(err.operation(), Some(Operation::Protect), "{err}");

    fail_next(Operation::Protect);
    let err = secret
        .write()
        .err()
        .expect("write must fail when unsealing fails");
    assert_eq!(err.operation(), Some(Operation::Protect), "{err}");

    assert!(secret.read().unwrap().iter().all(|&b| b == 0x42));
}

/// `MemSafe::new` fails closed too.
#[test]
fn memsafe_construction_fails_closed() {
    for step in steps_before_init() {
        fail_next(step);
        let err = MemSafe::new([1u8; 16])
            .err()
            .unwrap_or_else(|| panic!("a MemSafe was handed out although {step:?} failed"));
        assert_eq!(err.operation(), Some(step), "{err}");
    }
}

/// Older Linux kernels lack some protections; memsafe skips only those.
/// Each case runs in a fresh process, where nothing has worked yet, so the
/// rule under test is the only thing that decides.
#[cfg(target_os = "linux")]
mod older_linux {
    use memsafe::Secret;
    use memsafe::error::Operation;
    use memsafe::fault_injection::{fail_next_with, pretend_kernel};

    /// Exit code for "behaved as expected". Not 0: a child that ran no test also exits 0.
    const PASS: i32 = 42;

    fn fails_at(step: Operation) -> bool {
        Secret::<32>::new_with(|_| {})
            .err()
            .is_some_and(|e| e.operation() == Some(step))
    }

    fn case(name: &str) -> bool {
        match name {
            // Linux 3.10 lacks fork wiping: skip it, keep the rest.
            "old kernel skips fork wiping" => {
                pretend_kernel(3, 10);
                fail_next_with(Operation::WipeOnFork, libc::EINVAL);
                Secret::<32>::new_with(|b| b.fill(7))
                    .is_ok_and(|mut s| s.read().is_ok_and(|v| v.iter().all(|&b| b == 7)))
            }
            // Linux 3.3 lacks dump exclusion.
            "old kernel skips dump exclusion" => {
                pretend_kernel(3, 3);
                fail_next_with(Operation::ExcludeFromCoreDumps, libc::EINVAL);
                Secret::<32>::new_with(|_| {}).is_ok()
            }
            // The kernel has it, so "unknown option" means something blocked it.
            "new kernel never skips" => {
                pretend_kernel(6, 8);
                fail_next_with(Operation::WipeOnFork, libc::EINVAL);
                fails_at(Operation::WipeOnFork)
            }
            // Only "unknown option" can mean missing; anything else is a refusal.
            "real refusal never skips" => {
                pretend_kernel(3, 10);
                fail_next_with(Operation::WipeOnFork, libc::EPERM);
                fails_at(Operation::WipeOnFork)
            }
            // Once it has worked, the kernel has it.
            "worked once means required" => {
                let worked = Secret::<32>::new_with(|_| {}).is_ok();
                pretend_kernel(3, 10);
                fail_next_with(Operation::WipeOnFork, libc::EINVAL);
                worked && fails_at(Operation::WipeOnFork)
            }
            _ => false,
        }
    }

    #[test]
    fn each_rule_in_a_fresh_process() {
        if let Ok(name) = std::env::var("MEMSAFE_OLDER_LINUX_CASE") {
            std::process::exit(if case(&name) { PASS } else { 1 });
        }

        for name in [
            "old kernel skips fork wiping",
            "old kernel skips dump exclusion",
            "new kernel never skips",
            "real refusal never skips",
            "worked once means required",
        ] {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["older_linux::each_rule_in_a_fresh_process", "--exact"])
                .env("MEMSAFE_OLDER_LINUX_CASE", name)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(PASS), "case failed: {name}");
        }
    }
}
