# talaan-ldap

LDAPv3 protocol adapter for Talaan.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. The LDAPv3 wire adapter (RFC 4511): bind, search, add, modify, delete, compare, WhoAmI, and the time-travel search control. Enable the `tls` feature (default) for LDAPS with rustls.

In 0.4: PROXY protocol v1/v2 from trusted TCP load balancers (`Options.proxy`), so per-address lockout sees the real client.

Docs: https://talaan-dev.github.io/docs/

```toml
[dependencies]
talaan-ldap = "0.4.1"
```

License: Apache-2.0
