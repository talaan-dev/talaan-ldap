# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.4.3] - 2026-12-07

### Fixed
- LDAP extensible matches go to talaan-core's Filter::extensible: the AD bitwise rules 1.2.840.113556.1.4.803/.804 are evaluated and `(attr:=v)` is an equality match. Needed with talaan-core 0.4.22, under which a NOT over an unevaluated match no longer matches every entry.

### Changed
- talaan-core 0.4.22.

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
