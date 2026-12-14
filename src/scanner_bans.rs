//! Bans clients that probe for paths no real visitor requests, such as `/wp-admin`.
//!
//! Scanners request well-known paths of software a site does not run, such as
//! `wp-login.php`, other PHP files, `.env` files and `.git` directories. A request
//! whose path has a segment matching a [`ScannerTrap`] is a probe: it is
//! answered 404 without reaching an upstream and counted against the client's
//! address. A client that makes [`ScannerBan`]'s number of probes within an
//! hour is banned for the ban duration, and every request it makes during the
//! ban is refused before routing, whatever the hostname.
//!
//! Paths are matched after the same normalization as [`crate::BlockedPath`],
//! so `/WP-ADMIN/` and `/blog//wp-admin/../wp-admin` are probes too.
//!
//! Probes are counted with [`pingora_limits::rate::Rate`] and bans are held in
//! a [`pingora_memory_cache::MemoryCache`], both bounded in memory, so a flood
//! of addresses evicts old entries rather than growing without limit. Bans
//! live only in memory and end when the proxy restarts.

use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::str::FromStr;
use std::time::Duration;

use pingora_limits::rate::Rate;
use pingora_memory_cache::MemoryCache;

use crate::blocked_paths::normalize;

const PROBE_WINDOW: Duration = Duration::from_hours(1);
const BANNED_CLIENTS_CAPACITY: usize = 65_536;
const EXTENSION_MARKER: char = '*';
const FORBIDDEN_TRAP_CHARACTERS: [char; 4] = ['/', '\\', '+', '!'];

/// A path segment, or segment ending, that only scanners request.
///
/// `wp-admin` matches a segment named exactly `wp-admin`, and `*.php` matches
/// any segment ending in `.php`. Matching ignores case.
///
/// # Examples
///
/// ```
/// use host_proxy::ScannerTrap;
///
/// let wordpress: ScannerTrap = "wp-admin".parse().unwrap();
/// let php: ScannerTrap = "*.php".parse().unwrap();
/// assert_eq!(php.to_string(), "*.php");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScannerTrap {
    /// Matches a path segment equal to this text.
    Segment(String),
    /// Matches a path segment ending in this text.
    Extension(String),
}

/// Why a scanner trap could not be parsed.
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidScannerTrap {
    text: String,
}

impl fmt::Display for InvalidScannerTrap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "invalid scanner trap {:?}, expected a path segment such as wp-admin \
             or an ending such as *.php, without '/', '\\', '+', '!' or spaces",
            self.text
        )
    }
}

impl std::error::Error for InvalidScannerTrap {}

impl FromStr for ScannerTrap {
    type Err = InvalidScannerTrap;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let trimmed = text.trim();
        let invalid = || InvalidScannerTrap {
            text: text.to_string(),
        };
        let has_forbidden_character = trimmed.chars().any(|character| {
            character.is_whitespace() || FORBIDDEN_TRAP_CHARACTERS.contains(&character)
        });
        if has_forbidden_character {
            return Err(invalid());
        }
        let trap = match trimmed.strip_prefix(EXTENSION_MARKER) {
            Some(ending) => ScannerTrap::Extension(ending.to_lowercase()),
            None => ScannerTrap::Segment(trimmed.to_lowercase()),
        };
        let pattern = match &trap {
            ScannerTrap::Segment(segment) => segment,
            ScannerTrap::Extension(ending) => ending,
        };
        if pattern.is_empty() || pattern.contains(EXTENSION_MARKER) {
            return Err(invalid());
        }
        Ok(trap)
    }
}

impl fmt::Display for ScannerTrap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScannerTrap::Segment(segment) => formatter.write_str(segment),
            ScannerTrap::Extension(ending) => write!(formatter, "{EXTENSION_MARKER}{ending}"),
        }
    }
}

impl ScannerTrap {
    fn matches(&self, normalized_segment: &str) -> bool {
        match self {
            ScannerTrap::Segment(segment) => normalized_segment == segment,
            ScannerTrap::Extension(ending) => normalized_segment.ends_with(ending.as_str()),
        }
    }
}

/// When to ban a client that probes for scanner paths, and for how long.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
/// use std::time::Duration;
///
/// use host_proxy::ScannerBan;
///
/// let ban = ScannerBan::new(
///     vec!["wp-admin".parse().unwrap(), "*.php".parse().unwrap()],
///     NonZeroU32::new(5).unwrap(),
///     Duration::from_secs(86_400),
/// );
/// ```
#[derive(Clone, Debug)]
pub struct ScannerBan {
    traps: Vec<ScannerTrap>,
    ban_after_probes: NonZeroU32,
    ban_duration: Duration,
}

impl ScannerBan {
    /// Ban a client once it makes `ban_after_probes` probes matching `traps`
    /// within an hour, for `ban_duration`.
    #[must_use]
    pub fn new(
        traps: Vec<ScannerTrap>,
        ban_after_probes: NonZeroU32,
        ban_duration: Duration,
    ) -> Self {
        ScannerBan {
            traps,
            ban_after_probes,
            ban_duration,
        }
    }

    pub(crate) fn has_traps(&self) -> bool {
        !self.traps.is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProbeVerdict {
    Counted,
    Banned,
}

pub(crate) struct ScannerBans {
    traps: Vec<ScannerTrap>,
    probes_by_client: Rate,
    ban_after_probes: isize,
    ban_duration: Duration,
    banned_clients: MemoryCache<IpAddr, ()>,
}

impl ScannerBans {
    pub(crate) fn new(ban: ScannerBan) -> Self {
        ScannerBans {
            traps: ban.traps,
            probes_by_client: Rate::new(PROBE_WINDOW),
            ban_after_probes: isize::try_from(ban.ban_after_probes.get()).unwrap_or(isize::MAX),
            ban_duration: ban.ban_duration,
            banned_clients: MemoryCache::new(BANNED_CLIENTS_CAPACITY),
        }
    }

    pub(crate) fn ban_duration(&self) -> Duration {
        self.ban_duration
    }

    pub(crate) fn is_banned(&self, client: IpAddr) -> bool {
        self.banned_clients.get(&client).0.is_some()
    }

    pub(crate) fn is_probe(&self, requested_path: &str) -> bool {
        normalize(requested_path).is_some_and(|normalized| {
            normalized
                .split('/')
                .any(|segment| self.traps.iter().any(|trap| trap.matches(segment)))
        })
    }

    pub(crate) fn record_probe(&self, client: IpAddr) -> ProbeVerdict {
        let probes_this_window = self.probes_by_client.observe(&client, 1);
        if probes_this_window < self.ban_after_probes {
            return ProbeVerdict::Counted;
        }
        self.banned_clients
            .put(&client, (), Some(self.ban_duration));
        ProbeVerdict::Banned
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::num::NonZeroU32;
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{ProbeVerdict, ScannerBan, ScannerBans, ScannerTrap};

    const SHORT_BAN: Duration = Duration::from_millis(50);

    fn bans(traps: &[&str], ban_after_probes: u32, ban_duration: Duration) -> ScannerBans {
        ScannerBans::new(ScannerBan::new(
            traps.iter().map(|trap| trap.parse().unwrap()).collect(),
            NonZeroU32::new(ban_after_probes).unwrap(),
            ban_duration,
        ))
    }

    fn scanner() -> IpAddr {
        "203.0.113.7".parse().unwrap()
    }

    #[test]
    fn a_segment_trap_matches_that_segment_anywhere_in_the_path() {
        let wordpress = bans(&["wp-admin"], 5, SHORT_BAN);

        assert!(wordpress.is_probe("/wp-admin"));
        assert!(wordpress.is_probe("/blog/wp-admin/install.php"));
        assert!(wordpress.is_probe("/WP-ADMIN/"));
        assert!(wordpress.is_probe("/blog//wp%2Dadmin"));
        assert!(!wordpress.is_probe("/wp-administrator"));
        assert!(!wordpress.is_probe("/products/wp"));
    }

    #[test]
    fn an_extension_trap_matches_any_segment_ending_in_it() {
        let php = bans(&["*.php"], 5, SHORT_BAN);

        assert!(php.is_probe("/index.php"));
        assert!(php.is_probe("/vendor/phpunit/eval-stdin.PHP"));
        assert!(!php.is_probe("/php"));
        assert!(!php.is_probe("/download/0123456789abcdef"));
    }

    #[test]
    fn dotted_names_such_as_env_and_git_are_trapped() {
        let secrets = bans(&[".env", ".git"], 5, SHORT_BAN);

        assert!(secrets.is_probe("/.env"));
        assert!(secrets.is_probe("/app/.git/config"));
        assert!(!secrets.is_probe("/environment"));
    }

    #[test]
    fn a_client_is_banned_on_the_probe_that_reaches_the_threshold() {
        let wordpress = bans(&["wp-admin"], 3, SHORT_BAN);

        assert_eq!(wordpress.record_probe(scanner()), ProbeVerdict::Counted);
        assert_eq!(wordpress.record_probe(scanner()), ProbeVerdict::Counted);
        assert!(!wordpress.is_banned(scanner()));
        assert_eq!(wordpress.record_probe(scanner()), ProbeVerdict::Banned);
        assert!(wordpress.is_banned(scanner()));
    }

    #[test]
    fn other_clients_are_not_banned_with_the_scanner() {
        let wordpress = bans(&["wp-admin"], 1, Duration::from_mins(1));

        wordpress.record_probe(scanner());

        assert!(!wordpress.is_banned("198.51.100.4".parse().unwrap()));
    }

    #[test]
    fn a_ban_ends_after_its_duration() {
        let wordpress = bans(&["wp-admin"], 1, SHORT_BAN);

        wordpress.record_probe(scanner());
        assert!(wordpress.is_banned(scanner()));
        std::thread::sleep(SHORT_BAN.saturating_mul(2));

        assert!(!wordpress.is_banned(scanner()));
    }

    #[test]
    fn malformed_traps_are_rejected() {
        for text in [
            "",
            "*",
            "wp-admin/install.php",
            "a+b",
            "a!b",
            "two words",
            "**.php",
            "*.p*p",
        ] {
            assert!(
                text.parse::<ScannerTrap>().is_err(),
                "{text:?} should be rejected"
            );
        }
    }

    proptest! {
        #[test]
        fn a_trap_parses_back_from_its_display(pattern in "[a-z0-9._-]{1,12}", extension in any::<bool>()) {
            let text = if extension { format!("*{pattern}") } else { pattern };
            let trap: ScannerTrap = text.parse().unwrap();

            prop_assert_eq!(trap.to_string().parse::<ScannerTrap>().unwrap(), trap);
        }

        #[test]
        fn a_segment_trap_matches_its_segment_in_any_case_and_position(
            segment in "[a-z0-9_-]{1,12}",
            before in prop::collection::vec("[a-z0-9]{1,6}", 0..3),
            uppercase in any::<bool>(),
        ) {
            let trap_bans = bans(&[segment.as_str()], 5, SHORT_BAN);
            let written = if uppercase { segment.to_uppercase() } else { segment.clone() };
            let path = format!("/{}", before.iter().chain(std::iter::once(&written)).cloned().collect::<Vec<_>>().join("/"));

            prop_assert!(trap_bans.is_probe(&path), "{} should be a probe", path);
        }
    }
}
