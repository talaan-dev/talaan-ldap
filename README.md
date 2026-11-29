# talaan-ldap

LDAPv3 protocol adapter for Talaan.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. The LDAPv3 wire adapter (RFC 4511): bind, search, add, modify, delete, compare, WhoAmI, and the time-travel search control. Enable the `tls` feature (default) for LDAPS with rustls.

```toml
[dependencies]
talaan-ldap = { git = "https://github.com/talaan-dev/talaan-ldap", tag = "v0.1.0" }
```

License: Apache-2.0
