//! RFC 2696 paged results: the cookie that pins a search to one snapshot.
//!
//! The cookie is a MAC-protected token. It is not an authorization check and not a secrecy
//! mechanism: the snapshot position, the page position and the request fingerprint are all
//! visible to the client. What the cookie does is stop a client from editing those values, from
//! reusing a cookie for a different request or principal, and from extending its lifetime. Access
//! is checked again on every page.
//!
//! Layout: version (1) | key fingerprint (4) | seq (8) | issued (8) | as-of digest (32) |
//! request context (32) | last sort key of the page (rest) | HMAC-SHA256 tag (32). The MAC covers
//! everything before the tag.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

/// Cookie format version. Anything else (including the old decimal offsets) is refused.
pub const VERSION: u8 = 1;
/// Largest page a client gets; a bigger `pageSize` is clamped to this before the cookie is made.
pub const MAX_PAGE_SIZE: usize = 500;
/// A cookie stops working this long after its first page.
pub const LIFETIME_SECS: u64 = 15 * 60;
/// Cookies longer than this are refused before they are parsed.
pub const MAX_COOKIE_BYTES: usize = 512;
/// How long a page for a snapshot this member has not applied yet waits for it.
pub const LAG_WAIT: Duration = Duration::from_secs(2);
/// Pages that may wait for a lagging member at once; more get busy (51) at once.
pub const MAX_LAG_WAITERS: usize = 64;

const LABEL: &[u8] = b"talaan-ldap paging cookie v1";
const HEADER: usize = 1 + 4 + 8 + 8 + 32 + 32;
const TAG: usize = 32;

/// Per-member paging state: the cookie key, and how many pages are waiting for a lagging member.
pub struct Paging {
    key: [u8; 32],
    waiters: AtomicUsize,
}

impl Paging {
    /// A member with this exact key (for example one read from `paging_key_file`).
    pub fn with_key(key: [u8; 32]) -> Self {
        Self {
            key,
            waiters: AtomicUsize::new(0),
        }
    }

    /// A random key for this process. Cookies die when the process restarts.
    pub fn random() -> Self {
        let mut key = [0u8; 32];
        getrandom::getrandom(&mut key).expect("the OS random source is available");
        Self::with_key(key)
    }

    /// Cluster mode: every member derives the same key from the shared cluster secret, so a
    /// cookie from one member works on any other.
    pub fn from_cluster_secret(secret: &[u8]) -> Self {
        Self::with_key(hkdf_sha256(&[0u8; 32], secret, LABEL))
    }

    /// The first four bytes of SHA-256 of the key. Safe to log; the key is not.
    pub fn fingerprint(&self) -> [u8; 4] {
        let d = Sha256::digest(self.key);
        [d[0], d[1], d[2], d[3]]
    }

    /// Make a cookie for `pin`. None when it would exceed [`MAX_COOKIE_BYTES`].
    pub fn seal(&self, pin: &Pin) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(HEADER + pin.after.len() + TAG);
        out.push(VERSION);
        out.extend_from_slice(&self.fingerprint());
        out.extend_from_slice(&pin.seq.to_be_bytes());
        out.extend_from_slice(&pin.issued.to_be_bytes());
        out.extend_from_slice(&pin.as_of);
        out.extend_from_slice(&pin.ctx);
        out.extend_from_slice(&pin.after);
        let tag = hmac(&self.key, &[&out]);
        out.extend_from_slice(&tag);
        (out.len() <= MAX_COOKIE_BYTES).then_some(out)
    }

    /// Check and read a cookie made by [`Paging::seal`] at `now` (unix seconds).
    pub fn open(&self, bytes: &[u8], now: u64) -> Result<Pin, CookieError> {
        if bytes.len() < HEADER + 1 + TAG || bytes.len() > MAX_COOKIE_BYTES {
            return Err(CookieError::Invalid);
        }
        if bytes[0] != VERSION || bytes[1..5] != self.fingerprint() {
            return Err(CookieError::Invalid);
        }
        let (body, tag) = bytes.split_at(bytes.len() - TAG);
        let mut mac = HmacSha256::new_from_slice(&self.key).map_err(|_| CookieError::Invalid)?;
        mac.update(body);
        mac.verify_slice(tag).map_err(|_| CookieError::Invalid)?;
        let u64_at = |at: usize| u64::from_be_bytes(body[at..at + 8].try_into().unwrap_or([0; 8]));
        let issued = u64_at(13);
        if now > issued.saturating_add(LIFETIME_SECS) {
            return Err(CookieError::Expired);
        }
        Ok(Pin {
            seq: u64_at(5),
            issued,
            as_of: body[21..53].try_into().unwrap_or([0; 32]),
            ctx: body[53..85].try_into().unwrap_or([0; 32]),
            after: body[85..].to_vec(),
        })
    }

    /// Wait until this member has applied `seq`, for at most [`LAG_WAIT`]. False when it has not
    /// (or when [`MAX_LAG_WAITERS`] pages are already waiting). `head` reads the applied seq.
    pub async fn caught_up(&self, seq: u64, head: impl Fn() -> u64) -> bool {
        if head() >= seq {
            return true;
        }
        if self.waiters.fetch_add(1, AtomicOrdering::AcqRel) >= MAX_LAG_WAITERS {
            self.waiters.fetch_sub(1, AtomicOrdering::AcqRel);
            return false;
        }
        let _slot = WaiterSlot(&self.waiters);
        tokio::time::timeout(LAG_WAIT, async {
            while head() < seq {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok()
    }
}

impl Default for Paging {
    fn default() -> Self {
        Self::random()
    }
}

struct WaiterSlot<'a>(&'a AtomicUsize);

impl Drop for WaiterSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, AtomicOrdering::AcqRel);
    }
}

/// What a cookie pins: the snapshot, when page 1 ran, the as-of digest it was asked with, the
/// request context, and the sort key of the last entry the previous page returned.
#[derive(Debug, Clone, PartialEq)]
pub struct Pin {
    pub seq: u64,
    pub issued: u64,
    pub as_of: [u8; 32],
    pub ctx: [u8; 32],
    pub after: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieError {
    /// Malformed, from another key or version, or a bad MAC.
    Invalid,
    /// Older than [`LIFETIME_SECS`].
    Expired,
}

/// Digest of the as-of control value a search was asked with; all zeros when it had none.
pub fn as_of_digest(raw: Option<&[u8]>) -> [u8; 32] {
    raw.map_or([0; 32], |b| Sha256::digest(b).into())
}

/// Digest of the request fields that must match on every page (RFC 2696 section 3). Pass the
/// fields as a tuple: their `Debug` text is unambiguous (strings are quoted and escaped).
pub fn context(fields: &impl std::fmt::Debug) -> [u8; 32] {
    Sha256::digest(format!("{fields:?}")).into()
}

/// Sort order of a paged result: DN length, then DN bytes. Core uses the same order.
pub fn sort_key_cmp(dn: &str, key: &[u8]) -> Ordering {
    dn.len()
        .cmp(&key.len())
        .then_with(|| dn.as_bytes().cmp(key))
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = HmacSha256::new_from_slice(key).expect("HMAC takes a key of any length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// HKDF-SHA256 (RFC 5869), one 32-byte block.
fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = hmac(salt, &[ikm]);
    hmac(&prk, &[info, &[1]])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(after: &[u8]) -> Pin {
        Pin {
            seq: 42,
            issued: 1_000,
            as_of: as_of_digest(Some(b"42")),
            ctx: context(&("dc=x", 2)),
            after: after.to_vec(),
        }
    }

    #[test]
    fn hkdf_matches_rfc5869_case1() {
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let okm = hkdf_sha256(&salt, &ikm, &info);
        let want = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf,
        ];
        assert_eq!(okm, want);
    }

    #[test]
    fn round_trip() {
        let p = Paging::with_key([7; 32]);
        let c = p.seal(&pin(b"cn=a,dc=x")).unwrap();
        assert_eq!(p.open(&c, 1_000).unwrap(), pin(b"cn=a,dc=x"));
    }

    #[test]
    fn every_region_is_covered_by_the_mac() {
        let p = Paging::with_key([7; 32]);
        let c = p.seal(&pin(b"cn=a,dc=x")).unwrap();
        // Version, fingerprint, seq, issued, as-of, ctx, after, tag: flip one byte in each.
        for at in [0, 1, 5, 13, 21, 53, 85, c.len() - 1] {
            let mut bad = c.clone();
            bad[at] ^= 0x01;
            assert_eq!(p.open(&bad, 1_000), Err(CookieError::Invalid), "byte {at}");
        }
    }

    #[test]
    fn wrong_key_and_unknown_fingerprint_are_refused() {
        let c = Paging::with_key([7; 32]).seal(&pin(b"cn=a,dc=x")).unwrap();
        assert_eq!(
            Paging::with_key([8; 32]).open(&c, 1_000),
            Err(CookieError::Invalid)
        );
    }

    #[test]
    fn expires_after_the_lifetime() {
        let p = Paging::with_key([7; 32]);
        let c = p.seal(&pin(b"cn=a,dc=x")).unwrap();
        assert!(p.open(&c, 1_000 + LIFETIME_SECS).is_ok());
        assert_eq!(
            p.open(&c, 1_000 + LIFETIME_SECS + 1),
            Err(CookieError::Expired)
        );
    }

    #[test]
    fn old_decimal_cookies_and_junk_are_refused() {
        let p = Paging::with_key([7; 32]);
        for old in [&b"0"[..], b"50", b"4000000000000000000000000000000000"] {
            assert_eq!(p.open(old, 0), Err(CookieError::Invalid));
        }
        assert_eq!(
            p.open(&vec![1u8; MAX_COOKIE_BYTES + 1], 0),
            Err(CookieError::Invalid)
        );
    }

    #[test]
    fn oversized_cookie_is_not_made() {
        let p = Paging::with_key([7; 32]);
        assert!(p.seal(&pin(&[b'a'; 512])).is_none());
    }

    #[test]
    fn cluster_key_is_shared_and_label_bound() {
        let a = Paging::from_cluster_secret(&[9; 32]);
        let b = Paging::from_cluster_secret(&[9; 32]);
        assert_eq!(a.fingerprint(), b.fingerprint());
        let c = a.seal(&pin(b"x")).unwrap();
        assert!(b.open(&c, 1_000).is_ok());
        assert_ne!(
            Paging::from_cluster_secret(&[8; 32]).fingerprint(),
            a.fingerprint()
        );
    }

    #[test]
    fn context_separates_fields() {
        // Length-quoted Debug text: moving a character between two strings changes the digest.
        assert_ne!(context(&("ab", "c")), context(&("a", "bc")));
        assert_ne!(context(&(true,)), context(&(false,)));
    }

    #[tokio::test]
    async fn lag_waiters_are_capped_and_released() {
        let p = Paging::with_key([7; 32]);
        p.waiters.store(MAX_LAG_WAITERS, AtomicOrdering::SeqCst);
        // Above the cap: busy at once, no wait, and the count is left as it was.
        let started = std::time::Instant::now();
        assert!(!p.caught_up(5, || 0).await);
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(p.waiters.load(AtomicOrdering::SeqCst), MAX_LAG_WAITERS);
        p.waiters.store(0, AtomicOrdering::SeqCst);
        // Below the cap and already caught up: true, no slot kept.
        assert!(p.caught_up(5, || 5).await);
        assert_eq!(p.waiters.load(AtomicOrdering::SeqCst), 0);
        // A lagging member that never catches up: busy after the lag wait, slot released.
        assert!(!p.caught_up(5, || 0).await);
        assert_eq!(p.waiters.load(AtomicOrdering::SeqCst), 0);
    }
}
