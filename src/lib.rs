mod cell;
pub mod error;
mod ffi;
mod mem_safe;
mod ptr_ops;
mod secret;
#[cfg(feature = "type-state")]
pub mod type_state;

pub use error::MemoryError;
pub use mem_safe::{MemSafe, MemSafeRead, MemSafeWrite};
pub use secret::Secret;

/// Test-only (`--cfg memsafe_fault_injection`); never in a normal build.
#[cfg(memsafe_fault_injection)]
#[doc(hidden)]
pub use ffi::fault as fault_injection;
