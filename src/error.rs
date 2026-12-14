use std::error::Error;
use std::fmt::Display;

/// The protection step that failed. See [`MemoryError::operation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Operation {
    /// Allocating the page (`mmap`, `VirtualAlloc`).
    Allocate,
    /// Locking the page in RAM (`mlock`, `VirtualLock`). Fails over the lock limit.
    Lock,
    /// Excluding the page from core dumps (`madvise(MADV_DONTDUMP)`).
    ExcludeFromCoreDumps,
    /// Zeroing the page in forked children (`MADV_WIPEONFORK`, `INHERIT_ZERO`).
    WipeOnFork,
    /// Sealing or unsealing the page (`mprotect`, `VirtualProtect`).
    Protect,
    /// Unlocking the page (`munlock`, `VirtualUnlock`).
    Unlock,
    /// Releasing the page (`munmap`, `VirtualFree`).
    Release,
}

impl Display for Operation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Operation::Allocate => "allocate the protected page",
            Operation::Lock => "lock the page in RAM",
            Operation::ExcludeFromCoreDumps => "exclude the page from core dumps",
            Operation::WipeOnFork => "set the page to be zeroed in forked children",
            Operation::Protect => "change the page's protection",
            Operation::Unlock => "unlock the page",
            Operation::Release => "release the page",
        })
    }
}

#[derive(Debug)]
pub struct MemoryError {
    source: std::io::Error,
    operation: Option<Operation>,
}

impl From<std::io::Error> for MemoryError {
    fn from(err: std::io::Error) -> Self {
        MemoryError {
            source: err,
            operation: None,
        }
    }
}

impl MemoryError {
    /// The underlying OS error, or why the input was rejected.
    pub fn inner(&self) -> &std::io::Error {
        &self.source
    }

    /// The failed step, or `None` if the input was rejected before any OS call.
    pub fn operation(&self) -> Option<Operation> {
        self.operation
    }

    /// Records which step an OS error came from; the first one wins.
    pub(crate) fn during(mut self, operation: Operation) -> Self {
        if self.operation.is_none() {
            self.operation = Some(operation);
        }
        self
    }
}

impl Display for MemoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.operation {
            Some(operation) => write!(f, "Memory error: could not {operation}: {}", self.source),
            None => write!(f, "Memory error: {}", self.source),
        }
    }
}

impl Error for MemoryError {
    /// Expose the underlying `io::Error` to error-chain walkers (`anyhow`,
    /// `eyre`, `thiserror::Error::source`-aware reporters, etc.) so they
    /// can drill into the root cause without parsing the `Display` text.
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_includes_inner_error_message() {
        let err = MemoryError::from(std::io::Error::other("boom"));
        let rendered = format!("{err}");
        assert!(rendered.starts_with("Memory error:"));
        assert!(rendered.contains("boom"));
    }

    #[test]
    fn inner_exposes_io_error() {
        let err = MemoryError::from(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "bad input",
        ));
        assert_eq!(err.inner().kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn rejected_input_names_no_step() {
        let err = MemoryError::from(std::io::Error::other("bad input"));
        assert_eq!(err.operation(), None);
    }

    #[test]
    fn display_names_the_failed_step() {
        let err = MemoryError::from(std::io::Error::from_raw_os_error(1)).during(Operation::Lock);
        assert_eq!(err.operation(), Some(Operation::Lock));
        let rendered = format!("{err}");
        assert!(
            rendered.starts_with("Memory error: could not lock the page in RAM: "),
            "{rendered}"
        );
        assert!(rendered.contains("os error 1"), "{rendered}");
    }

    #[test]
    fn first_recorded_step_wins() {
        let err = MemoryError::from(std::io::Error::other("x"))
            .during(Operation::Lock)
            .during(Operation::Release);
        assert_eq!(err.operation(), Some(Operation::Lock));
    }
}
