//! LDAPv3 protocol adapter (RFC 4511) over TCP, and over TLS (LDAPS) with the `tls` feature.
//! It only speaks the wire protocol; every decision is made by `talaan_core::Directory`.

use futures::{SinkExt, StreamExt};
use ldap3_proto::{
    LdapCodec,
    control::LdapControl,
    proto::{
        LdapBindCred, LdapBindResponse, LdapExtendedResponse, LdapFilter, LdapModifyType, LdapMsg,
        LdapOp, LdapPartialAttribute, LdapResult, LdapResultCode, LdapSearchResultEntry,
        LdapSearchScope,
    },
};
use std::sync::Arc;
use std::time::Instant;
use talaan_core::application::directory::WHOAMI_OID;
use talaan_core::{
    AS_OF_CONTROL_OID, AsOf, DirError, Directory, Entry, Filter, Modification, Observer, Principal,
    Scope,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
#[cfg(feature = "tls")]
pub use tokio_rustls::TlsAcceptor;
use tokio_util::codec::Framed;

fn code(e: &DirError) -> LdapResultCode {
    match e {
        DirError::NoSuchObject => LdapResultCode::NoSuchObject,
        DirError::AlreadyExists => LdapResultCode::EntryAlreadyExists,
        DirError::NotAllowedOnNonLeaf => LdapResultCode::NotAllowedOnNonLeaf,
        DirError::InsufficientAccess => LdapResultCode::InsufficentAccessRights,
        DirError::InvalidCredentials => LdapResultCode::InvalidCredentials,
        DirError::InvalidDn => LdapResultCode::InvalidDNSyntax,
        DirError::ObjectClassViolation(_) => LdapResultCode::ObjectClassViolation,
        DirError::AttributeError(_) => LdapResultCode::ConstraintViolation,
        DirError::Unwilling(_) => LdapResultCode::UnwillingToPerform,
        DirError::Internal(_) => LdapResultCode::Other,
    }
}

fn result(code: LdapResultCode, message: impl Into<String>) -> LdapResult {
    LdapResult {
        code,
        matcheddn: String::new(),
        message: message.into(),
        referral: vec![],
    }
}

fn outcome<T>(r: &Result<T, DirError>) -> LdapResult {
    match r {
        Ok(_) => result(LdapResultCode::Success, ""),
        Err(DirError::Internal(m)) => {
            tracing::error!(error = %m, "internal error");
            result(LdapResultCode::Other, "internal error")
        }
        Err(e) => result(code(e), e.to_string()),
    }
}

pub fn to_filter(f: &LdapFilter) -> Filter {
    match f {
        LdapFilter::And(v) => Filter::And(v.iter().map(to_filter).collect()),
        LdapFilter::Or(v) => Filter::Or(v.iter().map(to_filter).collect()),
        LdapFilter::Not(b) => Filter::Not(Box::new(to_filter(b))),
        LdapFilter::Equality(a, v) | LdapFilter::Approx(a, v) => {
            Filter::Equal(a.clone(), v.clone())
        }
        LdapFilter::Present(a) => Filter::Present(a.clone()),
        LdapFilter::Substring(a, s) => Filter::Substring {
            attr: a.clone(),
            initial: s.initial.clone(),
            any: s.any.clone(),
            last: s.final_.clone(),
        },
        LdapFilter::GreaterOrEqual(a, v) => Filter::GreaterOrEqual(a.clone(), v.clone()),
        LdapFilter::LessOrEqual(a, v) => Filter::LessOrEqual(a.clone(), v.clone()),
        LdapFilter::Extensible(_) => Filter::Undefined,
    }
}

fn to_wire(e: Entry, types_only: bool) -> LdapSearchResultEntry {
    LdapSearchResultEntry {
        dn: e.dn,
        attributes: e
            .attrs
            .into_values()
            .map(|a| LdapPartialAttribute {
                atype: a.name,
                vals: if types_only {
                    vec![]
                } else {
                    a.values.into_iter().map(String::into_bytes).collect()
                },
            })
            .collect(),
    }
}

fn utf8(vals: Vec<Vec<u8>>) -> Result<Vec<String>, DirError> {
    vals.into_iter()
        .map(|v| {
            String::from_utf8(v)
                .map_err(|_| DirError::Unwilling("binary values are not supported".into()))
        })
        .collect()
}

fn msg(msgid: i32, op: LdapOp) -> LdapMsg {
    LdapMsg {
        msgid,
        op,
        ctrl: vec![],
    }
}

/// Run directory calls off the async threads: Argon2 and redb are CPU / disk bound.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, DirError> + Send + 'static,
) -> Result<T, DirError> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| Err(DirError::Internal(e.to_string())))
}

/// Find the "as of" control; reject other critical controls we don't implement (RFC 4511 §4.1.11).
fn controls(ctrl: &[LdapControl]) -> Result<Option<AsOf>, LdapResult> {
    let mut as_of = None;
    for c in ctrl {
        if let LdapControl::Unknown {
            oid,
            criticality,
            value,
        } = c
        {
            if oid == AS_OF_CONTROL_OID {
                let v = value
                    .as_deref()
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .unwrap_or("");
                as_of = Some(AsOf::parse(v).ok_or_else(|| {
                    result(
                        LdapResultCode::ProtocolError,
                        "as-of control value must be a sequence number or RFC 3339 time",
                    )
                })?);
            } else if *criticality {
                return Err(result(
                    LdapResultCode::UnavailableCriticalExtension,
                    format!("control {oid} not supported"),
                ));
            }
        }
    }
    Ok(as_of)
}

/// Handle one request. Returns the responses and whether to close the connection.
async fn process(
    dir: &Arc<Directory>,
    who: &mut Principal,
    req: LdapMsg,
) -> (&'static str, Vec<LdapMsg>, bool) {
    let id = req.msgid;
    let d = dir.clone();
    match req.op {
        LdapOp::BindRequest(b) => {
            let res = match b.cred {
                LdapBindCred::Simple(pw) => {
                    let r = blocking(move || d.bind(&b.dn, &pw)).await;
                    *who = r.clone().unwrap_or(Principal::Anonymous);
                    outcome(&r)
                }
                _ => {
                    *who = Principal::Anonymous;
                    result(
                        LdapResultCode::AuthMethodNotSupported,
                        "only simple bind is supported",
                    )
                }
            };
            (
                "bind",
                vec![msg(
                    id,
                    LdapOp::BindResponse(LdapBindResponse {
                        res,
                        saslcreds: None,
                    }),
                )],
                false,
            )
        }
        LdapOp::UnbindRequest => ("unbind", vec![], true),
        LdapOp::SearchRequest(s) => {
            let as_of = match controls(&req.ctrl) {
                Ok(a) => a,
                Err(res) => {
                    return (
                        "search",
                        vec![msg(id, LdapOp::SearchResultDone(res))],
                        false,
                    );
                }
            };
            let scope = match s.scope {
                LdapSearchScope::Base => Scope::Base,
                LdapSearchScope::OneLevel => Scope::One,
                LdapSearchScope::Subtree => Scope::Sub,
                LdapSearchScope::Children => Scope::Children,
            };
            let filter = to_filter(&s.filter);
            let p = who.clone();
            let r = blocking(move || d.search(&p, &s.base, scope, &filter, &s.attrs, as_of)).await;
            let mut out = Vec::new();
            let done = match r {
                Ok(mut entries) => {
                    let limit = usize::try_from(s.sizelimit).unwrap_or(0);
                    let over = limit > 0 && entries.len() > limit;
                    if over {
                        entries.truncate(limit);
                    }
                    out.extend(
                        entries
                            .into_iter()
                            .map(|e| msg(id, LdapOp::SearchResultEntry(to_wire(e, s.typesonly)))),
                    );
                    if over {
                        result(LdapResultCode::SizeLimitExceeded, "")
                    } else {
                        result(LdapResultCode::Success, "")
                    }
                }
                Err(e) => outcome::<()>(&Err(e)),
            };
            out.push(msg(id, LdapOp::SearchResultDone(done)));
            ("search", out, false)
        }
        LdapOp::AddRequest(a) => {
            let p = who.clone();
            let r = blocking(move || {
                let mut e = Entry::new(a.dn);
                for at in a.attributes {
                    e.set(&at.atype, utf8(at.vals)?);
                }
                d.add(&p, e)
            })
            .await;
            (
                "add",
                vec![msg(id, LdapOp::AddResponse(outcome(&r)))],
                false,
            )
        }
        LdapOp::ModifyRequest(m) => {
            let p = who.clone();
            let r = blocking(move || {
                let mut mods = Vec::new();
                for c in m.changes {
                    let (name, vals) = (c.modification.atype, utf8(c.modification.vals)?);
                    mods.push(match c.operation {
                        LdapModifyType::Add => Modification::Add(name, vals),
                        LdapModifyType::Delete => Modification::Delete(name, vals),
                        LdapModifyType::Replace => Modification::Replace(name, vals),
                        LdapModifyType::Increment => {
                            return Err(DirError::Unwilling("increment is not supported".into()));
                        }
                    });
                }
                d.modify(&p, &m.dn, &mods)
            })
            .await;
            (
                "modify",
                vec![msg(id, LdapOp::ModifyResponse(outcome(&r)))],
                false,
            )
        }
        LdapOp::DelRequest(target) => {
            let p = who.clone();
            let r = blocking(move || d.delete(&p, &target)).await;
            (
                "delete",
                vec![msg(id, LdapOp::DelResponse(outcome(&r)))],
                false,
            )
        }
        LdapOp::ModifyDNRequest(_) => (
            "modrdn",
            vec![msg(
                id,
                LdapOp::ModifyDNResponse(result(
                    LdapResultCode::UnwillingToPerform,
                    "rename is not supported yet",
                )),
            )],
            false,
        ),
        LdapOp::CompareRequest(c) => {
            let p = who.clone();
            let r = blocking(move || {
                let val = String::from_utf8(c.val)
                    .map_err(|_| DirError::Unwilling("binary values are not supported".into()))?;
                d.compare(&p, &c.dn, &c.atype, &val)
            })
            .await;
            let res = match r {
                Ok(true) => result(LdapResultCode::CompareTrue, ""),
                Ok(false) => result(LdapResultCode::CompareFalse, ""),
                Err(e) => outcome::<()>(&Err(e)),
            };
            ("compare", vec![msg(id, LdapOp::CompareResult(res))], false)
        }
        LdapOp::ExtendedRequest(x) if x.name == WHOAMI_OID => {
            let authz = match who {
                Principal::Anonymous => String::new(),
                p => format!("dn:{}", p.dn()),
            };
            let res = LdapExtendedResponse {
                res: result(LdapResultCode::Success, ""),
                name: None,
                value: Some(authz.into_bytes()),
            };
            (
                "whoami",
                vec![msg(id, LdapOp::ExtendedResponse(res))],
                false,
            )
        }
        LdapOp::ExtendedRequest(x) => {
            let res = LdapExtendedResponse {
                res: result(
                    LdapResultCode::ProtocolError,
                    format!("extended operation {} not supported", x.name),
                ),
                name: None,
                value: None,
            };
            (
                "extended",
                vec![msg(id, LdapOp::ExtendedResponse(res))],
                false,
            )
        }
        LdapOp::AbandonRequest(_) => ("abandon", vec![], false),
        _ => ("invalid", vec![], true),
    }
}

fn result_label(msgs: &[LdapMsg]) -> String {
    let code = msgs.last().and_then(|m| match &m.op {
        LdapOp::BindResponse(r) => Some(&r.res.code),
        LdapOp::SearchResultDone(r)
        | LdapOp::AddResponse(r)
        | LdapOp::ModifyResponse(r)
        | LdapOp::DelResponse(r)
        | LdapOp::ModifyDNResponse(r)
        | LdapOp::CompareResult(r) => Some(&r.code),
        LdapOp::ExtendedResponse(r) => Some(&r.res.code),
        _ => None,
    });
    code.map(|c| format!("{c:?}"))
        .unwrap_or_else(|| "none".into())
}

async fn session<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    dir: Arc<Directory>,
    obs: Arc<dyn Observer>,
) {
    let mut framed = Framed::new(stream, LdapCodec::default());
    let mut who = Principal::Anonymous;
    while let Some(Ok(req)) = framed.next().await {
        let start = Instant::now();
        let (op, responses, close) = process(&dir, &mut who, req).await;
        obs.ldap_operation(op, &result_label(&responses), start.elapsed().as_secs_f64());
        for r in responses {
            if framed.feed(r).await.is_err() {
                return;
            }
        }
        if framed.flush().await.is_err() || close {
            return;
        }
    }
}

/// Accept plain LDAP connections forever.
pub async fn serve(listener: TcpListener, dir: Arc<Directory>, obs: Arc<dyn Observer>) {
    loop {
        let Ok((sock, _)) = listener
            .accept()
            .await
            .inspect_err(|e| tracing::warn!(error = %e, "accept failed"))
        else {
            continue;
        };
        let (dir, obs) = (dir.clone(), obs.clone());
        tokio::spawn(async move {
            obs.ldap_connection(1);
            session(sock, dir, obs.clone()).await;
            obs.ldap_connection(-1);
        });
    }
}

/// Accept LDAPS connections forever.
#[cfg(feature = "tls")]
pub async fn serve_tls(
    listener: TcpListener,
    tls: TlsAcceptor,
    dir: Arc<Directory>,
    obs: Arc<dyn Observer>,
) {
    loop {
        let Ok((sock, peer)) = listener
            .accept()
            .await
            .inspect_err(|e| tracing::warn!(error = %e, "accept failed"))
        else {
            continue;
        };
        let (dir, obs, tls) = (dir.clone(), obs.clone(), tls.clone());
        tokio::spawn(async move {
            obs.ldap_connection(1);
            match tls.accept(sock).await {
                Ok(s) => session(s, dir, obs.clone()).await,
                Err(e) => tracing::debug!(%peer, error = %e, "TLS handshake failed"),
            }
            obs.ldap_connection(-1);
        });
    }
}

#[cfg(feature = "tls")]
pub fn tls_acceptor(cert: &std::path::Path, key: &std::path::Path) -> Result<TlsAcceptor, String> {
    use tokio_rustls::rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };
    let certs = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{}: {e}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}
