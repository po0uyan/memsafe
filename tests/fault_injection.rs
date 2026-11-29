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
