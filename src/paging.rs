//! RFC 2696 paged results: the cookie that pins a search to one snapshot.
//!
//! The cookie is a MAC-protected token. It is not an authorization check and not a secrecy
//! mechanism: the snapshot position, the page position and the request fingerprint are all
//! visible to the client. What the cookie does is stop a client from editing those values, from
//! reusing a cookie for a different request or principal, and from extending its lifetime. Access
//! is checked again on every page. Cookies reach every reader of the directory, so the key must
//! never be derived from a secret those readers could guess offline.
//!
//! Layout: version (1) | key fingerprint (4) | seq (8) | issued (8) | as-of digest (32) |
//! request context (32) | last sort key of the page (rest) | HMAC-SHA256 tag (32). The MAC covers
//! everything before the tag.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::time::Duration;
use tokio::sync::watch;

type HmacSha256 = Hmac<Sha256>;

/// Cookie format version. Anything else (including the old decimal offsets) is refused.
pub const VERSION: u8 = 1;
/// Largest page a client gets; a bigger `pageSize` is clamped to this before the cookie is made.
pub const MAX_PAGE_SIZE: usize = 500;
/// A cookie stops working this long after its first page.
pub const LIFETIME_SECS: u64 = 15 * 60;
/// A cookie issued further ahead than this (a member whose clock runs ahead) is refused.
pub const CLOCK_SKEW_SECS: u64 = 5 * 60;
/// Cookies longer than this are refused before they are parsed. Room for a DN of about 1900 bytes.
pub const MAX_COOKIE_BYTES: usize = 2048;
/// How long a page for a snapshot this member has not applied yet waits for it.
pub const LAG_WAIT: Duration = Duration::from_secs(2);
/// Pages that may wait for a lagging member at once; more get busy (51) at once.
pub const MAX_LAG_WAITERS: usize = 64;
/// How often the poller reads the applied seq while any page is waiting.
const POLL_EVERY: Duration = Duration::from_millis(10);

const HEADER: usize = 1 + 4 + 8 + 8 + 32 + 32;
const TAG: usize = 32;

/// Per-member paging state: the cookie key, the applied head (published by one poller), and how
/// many pages are waiting for a lagging member.
pub struct Paging {
    key: Vec<u8>,
    waiters: AtomicUsize,
    polling: AtomicBool,
    head: watch::Sender<u64>,
    fallbacks: AtomicU64,
}

impl std::fmt::Debug for Paging {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The key is never printed; the fingerprint is safe to show.
        f.debug_struct("Paging")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl Paging {
    /// A member with this key (for example the bytes of `ldap.paging_key_file`). HMAC takes a key
    /// of any length; callers should pass at least 32 random bytes. The cookie MAC uses a subkey
    /// derived from it, so a key file that another secret also uses does not make cookies an
    /// oracle for that secret.
    pub fn with_key(key: &[u8]) -> Self {
        Self {
            key: hmac(key, &[b"talaan-ldap paging cookie key v1"]).to_vec(),
            waiters: AtomicUsize::new(0),
            polling: AtomicBool::new(false),
            head: watch::channel(0).0,
            fallbacks: AtomicU64::new(0),
        }
    }

    /// Pages read from history instead of the live index: the head had moved, or the walk's
    /// snapshot is behind it. Counted since this member started.
    pub fn fallbacks(&self) -> u64 {
        self.fallbacks.load(AtomicOrdering::Relaxed)
    }

    /// Count one page read from history at `seq`.
    pub(crate) fn count_fallback(&self, seq: u64) {
        self.fallbacks.fetch_add(1, AtomicOrdering::Relaxed);
        tracing::debug!(seq, "paged page read from its snapshot in history");
    }

    /// A random 32-byte key for this process. Cookies die when the process restarts.
    pub fn random() -> Self {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("the OS random source is available");
        Self::with_key(&key)
    }

    /// A short keyed tag of the key: safe to log, not usable to recover or check the key.
    pub fn fingerprint(&self) -> [u8; 4] {
        let t = hmac(&self.key, &[b"talaan-ldap paging key fingerprint"]);
        [t[0], t[1], t[2], t[3]]
    }

    /// Make a cookie for `pin`. None when it would exceed [`MAX_COOKIE_BYTES`].
    pub fn seal(&self, pin: &Pin) -> Option<Vec<u8>> {
        // Every cookie names the last entry of a page, so its sort key is never empty.
        if pin.after.is_empty() {
            return None;
        }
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
        if issued > now.saturating_add(CLOCK_SKEW_SECS) {
            return Err(CookieError::Invalid);
        }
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

    /// Wait until this member has applied `seq`, for at most [`LAG_WAIT`]. False when it has not,
    /// or when [`MAX_LAG_WAITERS`] pages are already waiting. `read` returns the applied seq; it
    /// runs on a blocking thread, from one poller that runs only while pages are waiting, so its
    /// cost does not grow with the number of waiters.
    pub async fn caught_up<F>(self: &Arc<Self>, seq: u64, read: F) -> bool
    where
        F: Fn() -> u64 + Send + Sync + 'static,
    {
        if *self.head.borrow() >= seq {
            return true;
        }
        if self.waiters.fetch_add(1, AtomicOrdering::SeqCst) >= MAX_LAG_WAITERS {
            self.waiters.fetch_sub(1, AtomicOrdering::SeqCst);
            return false;
        }
        let _slot = WaiterSlot(&self.waiters);
        self.ensure_poller(Arc::new(read));
        let mut rx = self.head.subscribe();
        matches!(
            tokio::time::timeout(LAG_WAIT, rx.wait_for(|h| *h >= seq)).await,
            Ok(Ok(_))
        )
    }

    /// The waiter count, for tests that fill every slot.
    #[cfg(test)]
    pub(crate) fn waiters_for_test(&self) -> &AtomicUsize {
        &self.waiters
    }

    /// Start the poller unless one is running. It reads the head while any page waits, publishes
    /// it on the watch, and stops when nobody waits.
    fn ensure_poller<F>(self: &Arc<Self>, read: Arc<F>)
    where
        F: Fn() -> u64 + Send + Sync + 'static,
    {
        if self.polling.swap(true, AtomicOrdering::SeqCst) {
            return;
        }
        let me = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let r = Arc::clone(&read);
                let h = tokio::task::spawn_blocking(move || r()).await.unwrap_or(0);
                me.head.send_replace(h);
                if me.waiters.load(AtomicOrdering::SeqCst) == 0 {
                    me.polling.store(false, AtomicOrdering::SeqCst);
                    // A waiter that arrived while we were stopping must not be left without a
                    // poller: take the role back, or leave it to whoever already did.
                    if me.waiters.load(AtomicOrdering::SeqCst) == 0
                        || me.polling.swap(true, AtomicOrdering::SeqCst)
                    {
                        return;
                    }
                }
                tokio::time::sleep(POLL_EVERY).await;
            }
        });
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
        self.0.fetch_sub(1, AtomicOrdering::SeqCst);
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
    /// Malformed, from another key or version, a bad MAC, or issued in the future.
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
    fn round_trip() {
        let p = Paging::with_key(&[7; 32]);
        let c = p.seal(&pin(b"cn=a,dc=x")).unwrap();
        assert_eq!(p.open(&c, 1_000).unwrap(), pin(b"cn=a,dc=x"));
    }

    #[test]
    fn the_mac_key_is_a_subkey_of_the_configured_bytes() {
        let key = [7u8; 32];
        let p = Paging::with_key(&key);
        assert_ne!(p.key, key.to_vec());
        assert_eq!(p.key, Paging::with_key(&key).key);
    }

    #[test]
    fn every_byte_is_covered_by_the_mac() {
        let p = Paging::with_key(&[7; 32]);
        let c = p.seal(&pin(b"cn=a,dc=x")).unwrap();
        // Every byte: version, fingerprint, seq, issued, as-of, ctx, after and the tag.
        for at in 0..c.len() {
            let mut bad = c.clone();
            bad[at] ^= 0x01;
            assert_eq!(p.open(&bad, 1_000), Err(CookieError::Invalid), "byte {at}");
        }
    }

    #[test]
    fn truncated_and_random_input_is_refused_without_panic() {
        let p = Paging::with_key(&[7; 32]);
        let c = p.seal(&pin(b"cn=a,dc=x")).unwrap();
        for len in 0..c.len() {
            assert!(p.open(&c[..len], 1_000).is_err(), "prefix {len}");
        }
        // Pseudo-random inputs of every size up to the bound: never Ok, never a panic.
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for len in 0..=MAX_COOKIE_BYTES + 8 {
            let junk: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect();
            assert!(p.open(&junk, 1_000).is_err(), "junk of {len} bytes");
        }
    }

    #[test]
    fn wrong_key_and_unknown_fingerprint_are_refused() {
        let c = Paging::with_key(&[7; 32]).seal(&pin(b"cn=a,dc=x")).unwrap();
        assert_eq!(
            Paging::with_key(&[8; 32]).open(&c, 1_000),
            Err(CookieError::Invalid)
        );
    }

    #[test]
    fn expires_after_the_lifetime() {
        let p = Paging::with_key(&[7; 32]);
        let c = p.seal(&pin(b"cn=a,dc=x")).unwrap();
        assert!(p.open(&c, 1_000 + LIFETIME_SECS).is_ok());
        assert_eq!(
            p.open(&c, 1_000 + LIFETIME_SECS + 1),
            Err(CookieError::Expired)
        );
    }

    #[test]
    fn clock_skew_bounds_the_future() {
        let p = Paging::with_key(&[7; 32]);
        let c = p.seal(&pin(b"cn=a,dc=x")).unwrap();
        // Issued 300 s ahead of this member's clock: accepted. 301 s: refused.
        assert!(p.open(&c, 1_000 - CLOCK_SKEW_SECS).is_ok());
        assert_eq!(
            p.open(&c, 1_000 - CLOCK_SKEW_SECS - 1),
            Err(CookieError::Invalid)
        );
    }

    #[test]
    fn old_decimal_cookies_and_junk_are_refused() {
        let p = Paging::with_key(&[7; 32]);
        for old in [&b"0"[..], b"50", b"4000000000000000000000000000000000"] {
            assert_eq!(p.open(old, 0), Err(CookieError::Invalid));
        }
        assert_eq!(
            p.open(&vec![1u8; MAX_COOKIE_BYTES + 1], 0),
            Err(CookieError::Invalid)
        );
    }

    #[test]
    fn long_dns_page_and_oversized_cookies_are_refused_only_past_the_bound() {
        let p = Paging::with_key(&[7; 32]);
        // A 1000-byte DN (sort key) round-trips.
        let long = vec![b'a'; 1000];
        let c = p.seal(&pin(&long)).unwrap();
        assert_eq!(p.open(&c, 1_000).unwrap().after, long);
        // Past the bound: not made.
        let too_long = vec![b'a'; MAX_COOKIE_BYTES];
        assert!(p.seal(&pin(&too_long)).is_none());
    }

    #[test]
    fn fingerprint_is_keyed_and_key_is_not_printed() {
        let a = Paging::with_key(&[7; 32]);
        assert_ne!(a.fingerprint(), Paging::with_key(&[8; 32]).fingerprint());
        let shown = format!("{a:?}");
        assert!(!shown.contains("07"), "{shown}");
        assert!(shown.contains("fingerprint"));
    }

    #[test]
    fn two_members_with_one_key_accept_each_others_cookies() {
        let a = Paging::with_key(&[9; 32]);
        let b = Paging::with_key(&[9; 32]);
        let c = a.seal(&pin(b"x")).unwrap();
        assert!(b.open(&c, 1_000).is_ok());
    }

    #[test]
    fn context_separates_fields() {
        // Length-quoted Debug text: moving a character between two strings changes the digest.
        assert_ne!(context(&("ab", "c")), context(&("a", "bc")));
        assert_ne!(context(&(true,)), context(&(false,)));
    }

    #[tokio::test]
    async fn lag_waiters_are_capped_and_released() {
        let p = Arc::new(Paging::with_key(&[7; 32]));
        p.waiters.store(MAX_LAG_WAITERS, AtomicOrdering::SeqCst);
        // Above the cap: busy at once, no wait, and the count is left as it was.
        let started = std::time::Instant::now();
        assert!(!p.caught_up(5, || 0).await);
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(p.waiters.load(AtomicOrdering::SeqCst), MAX_LAG_WAITERS);
        p.waiters.store(0, AtomicOrdering::SeqCst);
        // Already caught up: true at once, no read and no slot kept.
        let reads = Arc::new(AtomicUsize::new(0));
        let r = reads.clone();
        p.head.send_replace(5);
        assert!(
            p.caught_up(5, move || {
                r.fetch_add(1, AtomicOrdering::SeqCst);
                5
            })
            .await
        );
        assert_eq!(reads.load(AtomicOrdering::SeqCst), 0);
        assert_eq!(p.waiters.load(AtomicOrdering::SeqCst), 0);
        // A lagging member that never catches up: busy after the lag wait, slot released.
        let p = Arc::new(Paging::with_key(&[7; 32]));
        assert!(!p.caught_up(5, || 0).await);
        assert_eq!(p.waiters.load(AtomicOrdering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_waiter_is_released_when_the_member_catches_up() {
        let p = Arc::new(Paging::with_key(&[7; 32]));
        let started = std::time::Instant::now();
        // The applied seq reaches 5 after about 50 ms.
        let t0 = std::time::Instant::now();
        let ok = p
            .caught_up(5, move || {
                if t0.elapsed() >= Duration::from_millis(50) {
                    5
                } else {
                    4
                }
            })
            .await;
        assert!(ok);
        assert!(started.elapsed() < LAG_WAIT);
        assert_eq!(p.waiters.load(AtomicOrdering::SeqCst), 0);
    }

    #[tokio::test]
    async fn read_cost_does_not_grow_with_the_number_of_waiters() {
        // Poller reads while `waiters` pages wait; the wait is cut at 500 ms (LAG_WAIT is 2 s).
        async fn reads_with(waiters: usize) -> usize {
            let p = Arc::new(Paging::with_key(&[7; 32]));
            let reads = Arc::new(AtomicUsize::new(0));
            let futs = (0..waiters).map(|_| {
                let (p, reads) = (p.clone(), reads.clone());
                async move {
                    p.caught_up(5, move || {
                        reads.fetch_add(1, AtomicOrdering::SeqCst);
                        0
                    })
                    .await
                }
            });
            let results =
                tokio::time::timeout(Duration::from_millis(500), futures::future::join_all(futs))
                    .await;
            assert!(results.is_err(), "the lag wait runs its full course");
            reads.load(AtomicOrdering::SeqCst)
        }
        // One poller serves every waiter, so ten waiters cost about what one does. Both counts
        // move together under load (a loaded machine polls less for both), so compare them.
        let one = reads_with(1).await;
        let ten = reads_with(10).await;
        assert!(one > 0, "the poller reads while a page waits");
        assert!(
            ten <= 2 * one + 5,
            "{ten} reads for 10 waiters, {one} for 1"
        );
    }
}
