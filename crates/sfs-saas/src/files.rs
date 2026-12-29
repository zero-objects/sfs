//! How many files and connections the process may have open.
//!
//! The soft limit is low by default (256 on macOS, 1024 on most Linux
//! systems), and a server that reaches it can neither open a store nor take a
//! connection.

/// The most the server asks for; macOS refuses more than 10240.
#[cfg(unix)]
const WANTED: u64 = if cfg!(target_vendor = "apple") { 10_240 } else { 65_536 };

/// The files this process may have open at once.
#[cfg(unix)]
pub(crate) fn open_files() -> u64 {
    use rustix::process::{getrlimit, Resource};
    getrlimit(Resource::Nofile).current.unwrap_or(u64::MAX)
}

/// Windows has no limit a server would reach.
#[cfg(not(unix))]
pub(crate) fn open_files() -> u64 {
    u64::MAX
}

/// Raises the limit of this process as far as the system lets it, and returns
/// what it is now.  For the start of a server.
pub fn raise_open_files() -> u64 {
    #[cfg(unix)]
    {
        use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
        let now = getrlimit(Resource::Nofile);
        let wanted = now.maximum.unwrap_or(u64::MAX).min(WANTED);
        if now.current.is_some_and(|current| current < wanted) {
            // Refused: the old limit stays, and the caller learns it.
            let _ = setrlimit(Resource::Nofile, Rlimit { current: Some(wanted), maximum: now.maximum });
        }
    }
    open_files()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn the_limit_is_raised_never_lowered() {
        let before = open_files();
        let after = raise_open_files();
        assert!(after >= before, "{before} -> {after}");
        assert_eq!(after, open_files());
        assert_eq!(raise_open_files(), after);
    }
}
