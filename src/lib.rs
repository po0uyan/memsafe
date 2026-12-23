mod cell;
pub mod error;
mod ffi;
mod mem_safe;
mod ptr_ops;
mod secret;
mod secret_bytes;
#[cfg(feature = "type-state")]
pub mod type_state;

pub use error::MemoryError;
pub use mem_safe::{MemSafe, MemSafeRead, MemSafeWrite};
pub use secret::Secret;
pub use secret_bytes::{SecretBytes, SecretPool};
