# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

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
