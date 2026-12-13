# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.7.0] - 2026-12-13

### Changed
- A critical request control that the operation does not read is refused with unavailableCriticalExtension (12). This applies to operations that send a response; abandon and unbind have none. ManageDsaIT and the password policy control are accepted on every operation. Non-critical controls are still ignored.
- Refused requests are counted under op="refused" in the LDAP operation metrics.
- A search whose sizeLimit or timeLimit is empty, or outside the 32-bit range, closes the connection after a Notice of Disconnection (protocolError).

### Fixed
- A negative search sizeLimit or timeLimit was read as a positive limit (a one-byte 0xFF as 255) or as no limit (-1 in 32 bits). It is now a protocolError (2).
- A bind that fails (refused, throttled, or TLS required) leaves the connection anonymous.

## [0.6.1] - 2026-12-12

### Fixed
- A paged-results control whose pageSize is a negative BER INTEGER is a protocolError (2), as documented for negative sizes. Such a size was read as an unsigned value and could serve a page.
- Requests with more than one paged-results control are refused (protocolError). A request frame that cannot be decoded exactly closes the connection, after a Notice of Disconnection (protocolError).

## [0.6.0] - 2026-12-12

### Added
- `Paging::fallbacks()` counts the paged-results pages that were read from history instead of the live index: a write landed during the page, or the walk's snapshot is behind the head. Each such page also logs one debug line.

### Changed
- Paged results (RFC 2696) read one snapshot for the whole search. Page 1 pins the directory position into the cookie, and later pages read that position, so writes made between pages no longer cause skipped or repeated entries.
- Paged-results cookies are authenticated (HMAC-SHA256) and bound to the request and the bound principal. A cookie from an older version (the decimal offset) is refused with unwillingToPerform (53): the client must start the search again. A rolling upgrade across cluster members restarts any paged search that spans old and new members.
- Cookies expire 15 minutes after page 1 (unwillingToPerform, 53). A cookie issued more than 5 minutes ahead of this server's clock is refused.
- A negative pageSize is a protocolError (2). A cookie can name a DN of about 1900 bytes.
- The as-of control must be sent the same way on every page of one paged search (protocolError otherwise).
- Continuation references are returned on the first page only.
- A page size above 500 is served as 500. A page size of 0 abandons the paged result without running the search.
- A paged search honours the client's sizelimit, as an unpaged one does. Its sizeLimitExceeded is reported on the last page.
- A page that needs a snapshot this server has not applied yet waits up to 2 s for it, then returns busy (51). At most 64 pages wait at once; one background poller reads the applied seq while any page waits.
- A paged search reads the live index for each page whose snapshot is still the current state, with or without an as-of control. A page after a write reads the pinned snapshot from history, so its cost grows with the history it has to replay.
- Needs talaan-core 0.4.24: the search time limit and the paged entry cap apply to every paged search, and the time limit also covers reading a past snapshot (with talaan-store-redb 0.4.5 or later).
- `Options` has a new `paging` field, so code that builds `Options` with a struct literal must set it (`Arc::new(Paging::default())` keeps a random per-process key).
- A store error reading the directory head fails the search with an error, rather than returning an empty page.
- History that `talaan compact` removes during a paged walk makes the next page unwillingToPerform (53), with a message to start the search again.
- The cookie key comes from `Options::paging`. Pass a key with `Paging::with_key` (the talaan server reads it from `ldap.paging_key_file`). Without one, the key is random for the process and cookies end at restart. The key is never derived from the cluster secret: cookies are readable by every LDAP reader, so a key derived from a shared secret would let them guess it offline.

## [0.5.1] - 2026-12-07

### Added
- Search filters may use the Active Directory bitwise matching rules 1.2.840.113556.1.4.803 (all bits set) and 1.2.840.113556.1.4.804 (any bit set) on 32-bit flag-word attributes (-2 and 4294967294 are the same bits, as AD stores them). For example, `(!(userAccountControl:1.2.840.113556.1.4.803:=2))` selects entries whose userAccountControl does not have bit 2 set, including entries without the attribute; a value that is not a 32-bit integer is Undefined, so such an entry is not selected. An extensible match with no rule, such as `(cn:=x)`, is an equality match. Other extensible matches stay Undefined. Needs talaan-core 0.4.22, which also makes a NOT over an Undefined filter match nothing (RFC 4511).

## [0.5.0] - 2026-12-05

### Added
- Password Policy bind control (draft-behera-ldap-password-policy-10 §6, OID 1.3.6.1.4.1.42.2.27.8.5.1). A bind
  that carries the request control gets the response control when it succeeds: `error` = changeAfterReset (2) for a
  user with `pwdReset: TRUE` (must change at next login), for clients that read the draft control; an empty value
  otherwise. A wrong password gets no control, whatever the account's state, and neither does a bind whose
  must-change lookup fails. Other warnings and errors (expiry, lockout, quality) are not sent yet.

### Changed
- Needs talaan-core 0.4.21 (`Directory::try_must_change_password`).
- The README's install line says `0.5`.
- crates.io metadata: homepage and categories.

## [0.4.2] - 2026-12-04

### Added
- Binds are counted with how they arrived (talaan-core 0.4.12 `bind_via_transport`): `plain`, `starttls` or `ldaps`,
  so `talaan_logins_total` can show the binds still sent in clear text before you set `require_tls_for_bind`. Behind
  a balancer that terminates TLS, binds count as `plain`: that's what Talaan sees.

### Changed
- talaan-core 0.4.12.

## [0.4.1] - 2026-12-01

### Changed
- talaan-core 0.4.4 from crates.io (was a git tag), like the server.
- Searches follow the server's limits when they are on (talaan-core 0.4.4 `SearchLimits`; off by default in Talaan
  0.5.x; not for the admin or exempt accounts): the entries up to the limit, then `sizeLimitExceeded` (4) or
  `timeLimitExceeded` (3), as RFC 4511 §4.5.1 says. A paged search may hold up to `max_paged_entries` in all; a size
  cut is reported once, on the last page, and a time cut ends the paged search (no cookie).

## [0.4.0] - 2026-11-30

### Added
- `Options.proxy` (talaan-proxy `Trust`): behind a TCP load balancer, read the PROXY protocol v1/v2 header
  from trusted balancers so lockout, rate limits and connection caps see the real client. Default: trust
  nobody, read nothing.

## [0.3.0] - 2026-11-30

### Added
- SASL EXTERNAL: TLS client certificates (`tls_acceptor(cert, key, client_ca)`); the certificate's UID, otherwise its
  CN, is the login name. Clients without a certificate still connect.
- Binary attributes: values decoded from and encoded to the wire exactly; certificate attributes are returned as
  `;binary` (RFC 4522).
- Referrals (RFC 3296): SearchResultReference for subtrees held elsewhere, and the ManageDsaIT control.
- `DirError::Unavailable` maps to `unavailable` (52).

### Changed
- `process` and `session` take the client certificate's login (`cert: Option<&str>`).
- Follow talaan-core 0.3.0; rust-version 1.90.

## [0.2.0] - 2026-11-29

### Changes
- StartTLS (`Options::starttls`), SASL PLAIN over TLS, `require_tls_for_bind`.
- Simple paged results (RFC 2696) with a stateless cookie.
- Password Modify extended operation (RFC 3062).
- Modify DN.
- Referrals (result code 10) from read replicas; `busy` (51) when throttled or locked.
- Connection caps in total and per client address; refused connections get a Notice of Disconnection.
- Breaking: `serve` and `serve_tls` take `Options`.

## [0.1.1] - 2026-11-29

### Changed
- Follow talaan-core 0.1.1.

## [0.1.0] - 2026-11-29

### Added
- First release, split out of the Talaan workspace.
