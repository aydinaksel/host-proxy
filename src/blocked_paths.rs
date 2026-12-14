//! Paths a route refuses, matched against a normalized form of the request.
//!
//! A block list is only as strong as its matching. Upstreams commonly treat
//! `/API/WS`, `/api/ws/`, `/api//ws`, `/api/./ws` and `/api/%77s` as the same
//! route as `/api/ws`, so comparing the path as sent would let every one of
//! those variants through. Both the blocked paths and each requested path are
//! therefore normalized before they are compared:
//!
//! - percent-encoded bytes are decoded, and a malformed escape or a result that
//!   is not UTF-8 counts as unreadable,
//! - `/` and `\` both separate segments, and empty and `.` segments are dropped,
//! - `..` removes the segment before it,
//! - the result is lowercased.
//!
//! A blocked path covers itself and everything beneath it, so blocking
//! `/api/ws` also blocks `/api/ws/anything` but not `/api/wsx`. A request
//! whose path cannot be normalized is refused on any route that blocks paths,
//! since there is no way to tell whether it names a blocked one.
//!
//! The request is forwarded exactly as sent. Normalization is only used to
//! decide whether to refuse it.

use std::fmt;
use std::str::FromStr;

const SEGMENT_SEPARATORS: [char; 2] = ['/', '\\'];
const CURRENT_SEGMENT: &str = ".";
const PARENT_SEGMENT: &str = "..";
const PERCENT_SIGN: u8 = b'%';
const HEXADECIMAL_RADIX: u32 = 16;

/// A path a route refuses, together with every path beneath it.
///
/// # Examples
///
/// ```
/// use host_proxy::BlockedPath;
///
/// let upload: BlockedPath = "/api/ws".parse().unwrap();
/// assert_eq!(upload.to_string(), "/api/ws");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockedPath {
    normalized: String,
}

/// Why a blocked path could not be parsed.
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidBlockedPath {
    text: String,
}

impl fmt::Display for InvalidBlockedPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "invalid blocked path {:?}, expected an absolute path such as /api/upload",
            self.text
        )
    }
}

impl std::error::Error for InvalidBlockedPath {}

impl FromStr for BlockedPath {
    type Err = InvalidBlockedPath;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let trimmed = text.trim();
        let invalid = || InvalidBlockedPath {
            text: text.to_string(),
        };
        if !trimmed.starts_with('/') {
            return Err(invalid());
        }
        let normalized = normalize(trimmed).ok_or_else(invalid)?;
        Ok(BlockedPath { normalized })
    }
}

impl fmt::Display for BlockedPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.normalized)
    }
}

impl BlockedPath {
    fn covers(&self, normalized_request_path: &str) -> bool {
        let Some(remainder) = normalized_request_path.strip_prefix(&self.normalized) else {
            return false;
        };
        remainder.is_empty() || remainder.starts_with('/') || self.normalized.ends_with('/')
    }
}

/// Whether any of `blocked_paths` refuses a request for `requested_path`.
///
/// `requested_path` is the path as the client sent it, without the query.
/// A path that cannot be normalized is refused whenever `blocked_paths` is
/// not empty.
pub(crate) fn blocks(blocked_paths: &[BlockedPath], requested_path: &str) -> bool {
    if blocked_paths.is_empty() {
        return false;
    }
    normalize(requested_path).is_none_or(|normalized| {
        blocked_paths
            .iter()
            .any(|blocked_path| blocked_path.covers(&normalized))
    })
}

/// Whether `path`, once percent-decoded, has a `..` segment.
///
/// Browsers resolve dot segments before sending a request, so one left in
/// the path comes from a tool probing for path traversal.
pub(crate) fn has_parent_segment(path: &str) -> bool {
    percent_decode(path).is_some_and(|decoded| {
        decoded
            .split(SEGMENT_SEPARATORS)
            .any(|segment| segment == PARENT_SEGMENT)
    })
}

pub(crate) fn normalize(path: &str) -> Option<String> {
    let decoded = percent_decode(path)?;
    if !decoded.starts_with(SEGMENT_SEPARATORS) {
        return None;
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in decoded.split(SEGMENT_SEPARATORS) {
        match segment {
            "" | CURRENT_SEGMENT => {}
            PARENT_SEGMENT => {
                segments.pop();
            }
            named => segments.push(named),
        }
    }
    Some(format!("/{}", segments.join("/")).to_lowercase())
}

fn percent_decode(path: &str) -> Option<String> {
    let mut decoded = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        if byte == PERCENT_SIGN {
            let digits = [bytes.next()?, bytes.next()?];
            decoded.push(decode_hexadecimal_pair(digits)?);
        } else {
            decoded.push(byte);
        }
    }
    String::from_utf8(decoded).ok()
}

fn decode_hexadecimal_pair(digits: [u8; 2]) -> Option<u8> {
    let [high, low] = digits.map(|digit| char::from(digit).to_digit(HEXADECIMAL_RADIX));
    let value = high?.checked_mul(HEXADECIMAL_RADIX)?.checked_add(low?)?;
    u8::try_from(value).ok()
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{blocks, normalize, BlockedPath};

    fn blocked(paths: &[&str]) -> Vec<BlockedPath> {
        paths.iter().map(|path| path.parse().unwrap()).collect()
    }

    #[test]
    fn the_exact_path_and_everything_beneath_it_are_blocked() {
        let upload = blocked(&["/api/ws"]);

        assert!(blocks(&upload, "/api/ws"));
        assert!(blocks(&upload, "/api/ws/.websocket"));
    }

    #[test]
    fn a_sibling_that_only_shares_a_prefix_is_not_blocked() {
        let upload = blocked(&["/api/ws"]);

        assert!(!blocks(&upload, "/api/wsx"));
        assert!(!blocks(&upload, "/api/download/0123456789abcdef"));
        assert!(!blocks(&upload, "/"));
    }

    #[test]
    fn variants_an_upstream_would_treat_as_the_blocked_path_are_blocked() {
        let upload = blocked(&["/api/ws"]);

        for variant in [
            "/API/WS",
            "/Api/Ws",
            "/api/ws/",
            "//api//ws",
            "/api/./ws",
            "/api/download/../ws",
            "/api/%77s",
            "/api%2fws",
            "/api%2Fws",
            "\\api\\ws",
            "/../api/ws",
        ] {
            assert!(blocks(&upload, variant), "{variant} should be blocked");
        }
    }

    #[test]
    fn an_unreadable_path_is_blocked_only_where_paths_are_blocked() {
        for unreadable in ["/api/%zz", "/api/%7", "/api/%ff%fe", "relative/path"] {
            assert!(blocks(&blocked(&["/api/ws"]), unreadable), "{unreadable}");
            assert!(!blocks(&[], unreadable), "{unreadable}");
        }
    }

    #[test]
    fn blocking_the_root_blocks_every_path() {
        let everything = blocked(&["/"]);

        assert!(blocks(&everything, "/"));
        assert!(blocks(&everything, "/download/0123456789abcdef"));
    }

    #[test]
    fn a_blocked_path_must_be_absolute_and_readable() {
        for text in ["api/ws", "", "   ", "/api/%zz"] {
            assert!(
                text.parse::<BlockedPath>().is_err(),
                "{text:?} should be rejected"
            );
        }
    }

    #[test]
    fn a_blocked_path_displays_in_normalized_form() {
        assert_eq!(
            "/API//Upload/".parse::<BlockedPath>().unwrap().to_string(),
            "/api/upload"
        );
    }

    fn segment() -> impl Strategy<Value = String> {
        "[a-z0-9_-]{1,8}"
    }

    fn segments() -> impl Strategy<Value = Vec<String>> {
        prop::collection::vec(segment(), 1..5)
    }

    fn percent_encode_every_byte(text: &str) -> String {
        text.bytes().fold(String::new(), |mut encoded, byte| {
            write!(encoded, "%{byte:02X}").unwrap();
            encoded
        })
    }

    proptest! {
        #[test]
        fn a_normalized_path_has_no_empty_dot_or_parent_segments(path in "[/\\\\a-zA-Z0-9.%_-]{0,40}") {
            if let Some(normalized) = normalize(&path) {
                prop_assert!(normalized.starts_with('/'));
                prop_assert!(!normalized.contains("//"));
                prop_assert!(!normalized.contains('\\'));
                prop_assert!(normalized.split('/').skip(1).all(|part| part != "." && part != ".."));
                prop_assert_eq!(normalized.to_lowercase(), normalized);
            }
        }

        #[test]
        fn rewritten_forms_of_a_blocked_path_stay_blocked(
            parts in segments(),
            uppercase in any::<bool>(),
            doubled_slashes in any::<bool>(),
            trailing_slash in any::<bool>(),
            encoded_part in any::<prop::sample::Index>(),
            detour in segment(),
        ) {
            let path = format!("/{}", parts.join("/"));
            let blocked_paths = vec![path.parse::<BlockedPath>().unwrap()];
            let encoded_index = encoded_part.index(parts.len());

            let rewritten_parts: Vec<String> = parts
                .iter()
                .enumerate()
                .map(|(index, part)| {
                    let cased = if uppercase { part.to_uppercase() } else { part.clone() };
                    if index == encoded_index { percent_encode_every_byte(&cased) } else { cased }
                })
                .collect();
            let separator = if doubled_slashes { "//" } else { "/" };
            let mut rewritten = format!("/{detour}/..{separator}{}", rewritten_parts.join(separator));
            if trailing_slash {
                rewritten.push('/');
            }

            prop_assert!(blocks(&blocked_paths, &rewritten), "{} should block {}", path, rewritten);
            let beneath = format!("{rewritten}/{detour}");
            prop_assert!(blocks(&blocked_paths, &beneath));
        }

        #[test]
        fn extending_the_last_segment_escapes_the_block(parts in segments(), suffix in segment()) {
            let path = format!("/{}", parts.join("/"));
            let blocked_paths = vec![path.parse::<BlockedPath>().unwrap()];

            let extended = format!("{path}{suffix}");
            prop_assert!(!blocks(&blocked_paths, &extended));
        }

        #[test]
        fn a_blocked_path_parses_back_from_its_display(parts in segments()) {
            let blocked_path: BlockedPath = format!("/{}", parts.join("/")).parse().unwrap();

            prop_assert_eq!(blocked_path.to_string().parse::<BlockedPath>().unwrap(), blocked_path);
        }
    }
}
