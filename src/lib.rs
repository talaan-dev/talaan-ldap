//! LDAPv3 protocol adapter (RFC 4511) over TCP, LDAPS and StartTLS (with the `tls` feature).
//! It only speaks the wire protocol; every decision is made by `talaan_core::Directory`.
//!
//! Supported: bind (simple; SASL PLAIN over TLS; the Password Policy control), search (with
//! paged results and the as-of control), compare, add, modify, delete, modify DN, unbind, abandon, and the extended
//! operations WhoAmI, Password Modify and StartTLS.

use futures::{SinkExt, StreamExt};
use ldap3_proto::{
    LdapCodec,
    control::LdapControl,
    proto::{
        LdapBindCred, LdapBindResponse, LdapExtendedResponse, LdapFilter, LdapModifyType, LdapMsg,
        LdapOp, LdapPartialAttribute, LdapResult, LdapResultCode, LdapSearchRequest,
        LdapSearchResultEntry, LdapSearchScope,
    },
    simple::DisconnectionNotice,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
mod paging;
pub use paging::Paging;
use talaan_core::{
    AS_OF_CONTROL_OID, AsOf, Client, DirError, Directory, Entry, Filter, Modification, Observer,
    PASSWORD_MODIFY_OID, Principal, STARTTLS_OID, Scope, SearchEnd, Transport, WHOAMI_OID,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_util::bytes::BytesMut;
use tokio_util::codec::{Decoder, Encoder, Framed};

#[cfg(feature = "tls")]
pub use tokio_rustls::TlsAcceptor;

/// Listener settings.
#[derive(Clone, Default)]
pub struct Options {
    /// Refuse simple binds with a password on unencrypted connections (confidentialityRequired).
    pub require_tls_for_bind: bool,
    /// Open connections allowed in total; 0 = unlimited.
    pub max_connections: usize,
    /// Open connections allowed per client IP; 0 = unlimited.
    pub max_connections_per_ip: usize,
    /// Offer StartTLS on plain connections with this certificate.
    #[cfg(feature = "tls")]
    pub starttls: Option<TlsAcceptor>,
    /// Load balancers whose PROXY protocol header names the real client (default: none, so
    /// nothing is read and every peer is the client).
    pub proxy: talaan_proxy::Trust,
    /// Keys the paged-results cookies. Default: a random key for this process. Every member of a
    /// cluster passes the same key (talaan reads it from `ldap.paging_key_file`), so a cookie works
    /// on every member. The key is not derived from the cluster secret.
    pub paging: Arc<Paging>,
}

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
        DirError::Throttled { .. } => LdapResultCode::Busy,
        DirError::Referral(_) => LdapResultCode::Referral,
        DirError::Unavailable(_) => LdapResultCode::Unavailable,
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

fn error_result(e: &DirError) -> LdapResult {
    match e {
        DirError::Internal(m) => {
            tracing::error!(error = %m, "internal error");
            result(LdapResultCode::Other, "internal error")
        }
        DirError::Referral(url) => LdapResult {
            referral: vec![url.clone()],
            ..result(LdapResultCode::Referral, e.to_string())
        },
        e => result(code(e), e.to_string()),
    }
}

fn outcome<T>(r: &Result<T, DirError>) -> LdapResult {
    match r {
        Ok(_) => result(LdapResultCode::Success, ""),
        Err(e) => error_result(e),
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
        LdapFilter::Extensible(m) => Filter::extensible(
            m.type_.as_deref(),
            m.matching_rule.as_deref(),
            &m.match_value,
            m.dn_attributes,
        ),
    }
}

use base64::Engine as _;
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// Certificate attributes are transferred with the `;binary` option (RFC 4523 §2).
fn wire_name(name: &str) -> String {
    let base = name.split(';').next().unwrap_or(name);
    let certs = [
        "usercertificate",
        "cacertificate",
        "certificaterevocationlist",
        "authorityrevocationlist",
        "crosscertificatepair",
    ];
    if certs.contains(&base.to_ascii_lowercase().as_str()) {
        format!("{base};binary")
    } else {
        base.to_string()
    }
}

/// Values as the client sent them: binary attributes are stored base64-encoded.
fn values_in(attr: &str, vals: Vec<Vec<u8>>) -> Result<(String, Vec<String>), DirError> {
    let name = attr.split(';').next().unwrap_or(attr).to_string();
    if talaan_core::domain::entry::is_binary(&name) {
        Ok((name, vals.into_iter().map(|v| B64.encode(v)).collect()))
    } else {
        Ok((name, utf8(vals)?))
    }
}

fn to_wire(e: Entry, types_only: bool) -> LdapSearchResultEntry {
    LdapSearchResultEntry {
        dn: e.dn,
        attributes: e
            .attrs
            .into_values()
            .map(|a| LdapPartialAttribute {
                atype: wire_name(&a.name),
                vals: if types_only {
                    vec![]
                } else if talaan_core::domain::entry::is_binary(&a.name) {
                    a.values
                        .into_iter()
                        .map(|v| B64.decode(v.as_bytes()).unwrap_or_default())
                        .collect()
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
                .map_err(|_| DirError::Unwilling("values must be UTF-8 text (binary is allowed for jpegPhoto, userCertificate, ...)".into()))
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

fn ext(res: LdapResult, value: Option<Vec<u8>>) -> LdapOp {
    LdapOp::ExtendedResponse(LdapExtendedResponse {
        res,
        name: None,
        value,
    })
}

/// The response that answers `op` with `res` (for errors raised before handling it).
fn error_for(op: &LdapOp, id: i32, res: LdapResult) -> Vec<LdapMsg> {
    let resp = match op {
        LdapOp::BindRequest(_) => LdapOp::BindResponse(LdapBindResponse {
            res,
            saslcreds: None,
        }),
        LdapOp::SearchRequest(_) => LdapOp::SearchResultDone(res),
        LdapOp::AddRequest(_) => LdapOp::AddResponse(res),
        LdapOp::ModifyRequest(_) => LdapOp::ModifyResponse(res),
        LdapOp::DelRequest(_) => LdapOp::DelResponse(res),
        LdapOp::ModifyDNRequest(_) => LdapOp::ModifyDNResponse(res),
        LdapOp::CompareRequest(_) => LdapOp::CompareResult(res),
        LdapOp::UnbindRequest | LdapOp::AbandonRequest(_) => return vec![],
        _ => ext(res, None),
    };
    vec![msg(id, resp)]
}

/// Run directory calls off the async threads: Argon2 and storage are CPU / disk bound.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, DirError> + Send + 'static,
) -> Result<T, DirError> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| Err(DirError::Internal(e.to_string())))
}

struct SearchControls {
    as_of: Option<AsOf>,
    /// The as-of control's text, as sent (its digest goes into the paged cookie).
    as_of_raw: Option<Vec<u8>>,
    /// (page size, cookie) for RFC 2696 simple paged results.
    paged: Option<(usize, Vec<u8>)>,
    /// ManageDsaIT (RFC 3296): treat referral entries as plain entries.
    manage_dsa_it: bool,
}

/// Controls accepted on every operation when critical: ManageDsaIT (RFC 3296) applies to update
/// operations too, and clients send the password policy control on modify and add. On an
/// operation that does not use them, they change nothing.
const ANY_OPERATION_CONTROLS: &[&str] = &[MANAGE_DSA_IT_OID, PPOLICY_OID];
/// The controls each operation reads, by OID, besides `ANY_OPERATION_CONTROLS`. Paged results
/// are read by search only: the codec turns a paged control sent with any other operation into
/// `Unknown`, so it is refused when critical.
const SEARCH_CONTROLS: &[&str] = &[PAGED_OID, AS_OF_CONTROL_OID];

/// A critical control the operation does not read is refused (RFC 4511 §4.1.11). A non-critical
/// one is ignored. Criticality and OID come from the raw frame (see `Codec`).
fn refuse_critical(ctrl: &[LdapControl], reads: &[&str]) -> Result<(), LdapResult> {
    for c in ctrl {
        let (oid, critical) = match c {
            LdapControl::Unknown {
                oid, criticality, ..
            } => (oid.as_str(), *criticality),
            LdapControl::ManageDsaIT { criticality } => (MANAGE_DSA_IT_OID, *criticality),
            LdapControl::PasswordPolicyRequest { criticality } => (PPOLICY_OID, *criticality),
            _ => continue,
        };
        if critical && !ANY_OPERATION_CONTROLS.contains(&oid) && !reads.contains(&oid) {
            return Err(result(
                LdapResultCode::UnavailableCriticalExtension,
                format!("control {oid} not supported"),
            ));
        }
    }
    Ok(())
}

/// Read the controls we implement; refuse other critical ones (RFC 4511 §4.1.11).
fn search_controls(ctrl: &[LdapControl]) -> Result<SearchControls, LdapResult> {
    refuse_critical(ctrl, SEARCH_CONTROLS)?;
    let mut c = SearchControls {
        as_of: None,
        as_of_raw: None,
        paged: None,
        manage_dsa_it: false,
    };
    for x in ctrl {
        match x {
            LdapControl::ManageDsaIT { .. } => c.manage_dsa_it = true,
            LdapControl::Unknown { oid, value, .. } if oid == AS_OF_CONTROL_OID => {
                let v = value
                    .as_deref()
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .unwrap_or("");
                c.as_of = Some(AsOf::parse(v).ok_or_else(|| {
                    result(
                        LdapResultCode::ProtocolError,
                        "as-of control value must be a sequence number or RFC 3339 time",
                    )
                })?);
                c.as_of_raw = Some(v.as_bytes().to_vec());
            }
            LdapControl::SimplePagedResults { size, cookie } => {
                // RFC 2696 section 3: a negative pageSize is a protocol error, not an abandon.
                let size = usize::try_from(*size).map_err(|_| {
                    result(
                        LdapResultCode::ProtocolError,
                        "pageSize must not be negative",
                    )
                })?;
                if c.paged.is_some() {
                    return Err(result(
                        LdapResultCode::ProtocolError,
                        "only one paged-results control per request",
                    ));
                }
                c.paged = Some((size, cookie.clone()));
            }
            _ => {}
        }
    }
    Ok(c)
}

// ---------- tiny BER reader/writer for the Password Modify operation (RFC 3062) ----------

fn ber_len(b: &[u8]) -> Option<(usize, usize)> {
    let first = *b.first()?;
    if first < 0x80 {
        return Some((first as usize, 1));
    }
    let n = (first & 0x7f) as usize;
    if n == 0 || n > 8 {
        return None;
    }
    let len = b
        .get(1..=n)?
        .iter()
        .fold(0u64, |acc, x| (acc << 8) | *x as u64);
    Some((usize::try_from(len).ok()?, 1 + n))
}

fn ber_put_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .iter()
            .copied()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
}

/// The paged-results control OID (RFC 2696).
const PAGED_OID: &str = "1.2.840.113556.1.4.319";
/// ManageDsaIT (RFC 3296).
const MANAGE_DSA_IT_OID: &str = "2.16.840.1.113730.3.4.2";

/// A frame the server cannot read exactly as ldap3 would: the request is refused and the
/// connection closed. Never served with ldap3's unsigned value.
fn malformed() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "malformed paged-results control",
    )
}

/// The connection codec. ldap3_proto reads INTEGERs as zero-padded unsigned bytes, so 0xFF
/// arrives as 255. The hand reader re-reads each frame's paged-results pageSize, and a
/// SearchRequest's sizeLimit and timeLimit, as signed INTEGERs. The frame is refused unless its
/// controls match ldap3's one for one. Controls ldap3 does not keep criticality for are rebuilt
/// as `Unknown`, so every operation can refuse the critical ones it does not read.
#[derive(Default)]
struct Codec(LdapCodec);

impl Decoder for Codec {
    type Item = LdapMsg;
    type Error = std::io::Error;

    fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<LdapMsg>, Self::Error> {
        let Some(n) = frame_len(buf)? else {
            return Ok(None);
        };
        // Split without copying: the frame is decoded from its own bytes.
        let mut frame = buf.split_to(n);
        let raw = raw_frame(&frame).ok_or_else(malformed)?;
        let Some(mut msg) = self.0.decode(&mut frame)?.filter(|_| frame.is_empty()) else {
            return Err(malformed());
        };
        if msg.ctrl.len() != raw.controls.len() {
            return Err(malformed());
        }
        let search = matches!(msg.op, LdapOp::SearchRequest(_));
        let mut ctrl = Vec::with_capacity(raw.controls.len());
        for (c, r) in msg.ctrl.drain(..).zip(raw.controls) {
            // The OID ldap3 decoded must be the one in the frame, in the same place.
            let decoded = match &c {
                LdapControl::SimplePagedResults { .. } => Some(PAGED_OID),
                LdapControl::ManageDsaIT { .. } => Some(MANAGE_DSA_IT_OID),
                LdapControl::PasswordPolicyRequest { .. } => Some(PPOLICY_OID),
                LdapControl::Unknown { oid, .. } => Some(oid.as_str()),
                _ => None,
            };
            if decoded.is_some_and(|oid| oid != r.oid) {
                return Err(malformed());
            }
            // Criticality and OID are taken from the raw frame.
            ctrl.push(match c {
                LdapControl::SimplePagedResults { cookie, .. } if search => {
                    LdapControl::SimplePagedResults {
                        size: r.paged_size.ok_or_else(malformed)?,
                        cookie,
                    }
                }
                LdapControl::ManageDsaIT { .. } => LdapControl::ManageDsaIT {
                    criticality: r.critical,
                },
                LdapControl::PasswordPolicyRequest { .. } => LdapControl::PasswordPolicyRequest {
                    criticality: r.critical,
                },
                LdapControl::Unknown { value, .. } => LdapControl::Unknown {
                    oid: r.oid,
                    criticality: r.critical,
                    value,
                },
                _ => LdapControl::Unknown {
                    oid: r.oid,
                    criticality: r.critical,
                    value: None,
                },
            });
        }
        msg.ctrl = ctrl;
        if let LdapOp::SearchRequest(s) = &mut msg.op {
            let (size, time) = raw.limits.ok_or_else(malformed)?;
            // Out of INTEGER range for the field: refused with the connection closed.
            s.sizelimit = i32::try_from(size).map_err(|_| malformed())?;
            s.timelimit = i32::try_from(time).map_err(|_| malformed())?;
        }
        Ok(Some(msg))
    }
}

impl Encoder<LdapMsg> for Codec {
    type Error = std::io::Error;

    fn encode(&mut self, item: LdapMsg, dst: &mut BytesMut) -> Result<(), Self::Error> {
        self.0.encode(item, dst)
    }
}

/// Length of the LDAPMessage at the start of `buf`; None while it is incomplete. A header this
/// reader does not accept is an error, so the connection closes instead of waiting.
fn frame_len(buf: &[u8]) -> Result<Option<usize>, std::io::Error> {
    match buf.first() {
        None => return Ok(None),
        Some(0x30) => {}
        Some(_) => return Err(malformed()),
    }
    let Some(&first) = buf.get(1) else {
        return Ok(None);
    };
    let (len, hdr) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 8 {
            return Err(malformed());
        }
        let Some(bytes) = buf.get(2..2 + n) else {
            return Ok(None);
        };
        let len = bytes.iter().fold(0u64, |acc, x| (acc << 8) | *x as u64);
        (usize::try_from(len).map_err(|_| malformed())?, 2 + n)
    };
    let total = hdr.checked_add(len).ok_or_else(malformed)?;
    if total > ldap3_proto::DEFAULT_MAX_BER_SIZE {
        return Err(malformed());
    }
    Ok((buf.len() >= total).then_some(total))
}

/// One definite-length BER element at the start of `b`: (tag, contents, rest).
fn ber_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let (len, n) = ber_len(&b[1..])?;
    // A length near usize::MAX must not wrap around into a short, wrong body.
    let start = 1usize.checked_add(n)?;
    let end = start.checked_add(len)?;
    Some((tag, b.get(start..end)?, b.get(end..)?))
}

/// An INTEGER's contents as two's complement, most significant byte first (X.690 8.3.2).
fn ber_signed(b: &[u8]) -> Option<i64> {
    if b.is_empty() || b.len() > 8 {
        return None;
    }
    let mut raw = [if b[0] & 0x80 != 0 { 0xff } else { 0 }; 8];
    raw[8 - b.len()..].copy_from_slice(b);
    Some(i64::from_be_bytes(raw))
}

/// What the hand reader takes from one request frame (exactly one LDAPMessage).
struct RawFrame {
    /// Each control, in order.
    controls: Vec<RawControl>,
    /// A SearchRequest's sizeLimit and timeLimit, as signed INTEGERs.
    limits: Option<(i64, i64)>,
}

struct RawControl {
    oid: String,
    critical: bool,
    /// The pageSize, for the paged-results control only.
    paged_size: Option<i64>,
}

/// The request `frame` read exactly. None if it is not read exactly: a short or trailing
/// element, a wrong tag, a criticality that is not one octet, or an unreadable INTEGER.
fn raw_frame(frame: &[u8]) -> Option<RawFrame> {
    let (tag, msg, end) = ber_tlv(frame)?;
    if tag != 0x30 || !end.is_empty() {
        return None;
    }
    let (tag, _, rest) = ber_tlv(msg)?; // messageID
    if tag != 0x02 {
        return None;
    }
    let (op_tag, op, rest) = ber_tlv(rest)?; // protocolOp
    let limits = if op_tag == 0x63 {
        Some(search_limits(op)?)
    } else {
        None
    };
    let mut out = RawFrame {
        controls: Vec::new(),
        limits,
    };
    if rest.is_empty() {
        return Some(out);
    }
    let (tag, mut controls, end) = ber_tlv(rest)?;
    if tag != 0xa0 || !end.is_empty() {
        return None;
    }
    while !controls.is_empty() {
        let (tag, control, next) = ber_tlv(controls)?;
        if tag != 0x30 {
            return None;
        }
        controls = next;
        let (tag, oid, mut fields) = ber_tlv(control)?;
        if tag != 0x04 {
            return None;
        }
        let mut critical = false;
        if fields.first() == Some(&0x01) {
            // criticality BOOLEAN: one octet, any nonzero value is TRUE (as ldap3 reads it).
            let (_, flag, next) = ber_tlv(fields)?;
            if flag.len() != 1 {
                return None;
            }
            critical = flag[0] != 0;
            fields = next;
        }
        // Optional controlValue OCTET STRING, and nothing after it.
        let value = match fields.first() {
            None => None,
            Some(_) => {
                let (tag, v, rest) = ber_tlv(fields)?;
                if tag != 0x04 || !rest.is_empty() {
                    return None;
                }
                Some(v)
            }
        };
        let oid = String::from_utf8(oid.to_vec()).ok()?;
        let mut paged_size = None;
        if oid == PAGED_OID {
            // controlValue: SEQUENCE { size INTEGER, cookie OCTET STRING }, nothing extra.
            let (tag, seq, rest) = ber_tlv(value?)?;
            if tag != 0x30 || !rest.is_empty() {
                return None;
            }
            let (tag, int, rest) = ber_tlv(seq)?;
            if tag != 0x02 {
                return None;
            }
            let (tag, _cookie, rest) = ber_tlv(rest)?;
            if tag != 0x04 || !rest.is_empty() {
                return None;
            }
            paged_size = Some(ber_signed(int)?);
        }
        out.controls.push(RawControl {
            oid,
            critical,
            paged_size,
        });
    }
    Some(out)
}

/// The sizeLimit and timeLimit of a SearchRequest's contents (after baseObject, scope and
/// derefAliases), as signed INTEGERs.
fn search_limits(op: &[u8]) -> Option<(i64, i64)> {
    let (base, _, rest) = ber_tlv(op)?;
    let (scope, _, rest) = ber_tlv(rest)?;
    let (deref, _, rest) = ber_tlv(rest)?;
    if base != 0x04 || scope != 0x0a || deref != 0x0a {
        return None;
    }
    let (tag, size, rest) = ber_tlv(rest)?;
    let (tag2, time, _) = ber_tlv(rest)?;
    if tag != 0x02 || tag2 != 0x02 {
        return None;
    }
    Some((ber_signed(size)?, ber_signed(time)?))
}

type PasswdModify = (Option<String>, Option<String>, Option<String>);

/// `PasswdModifyRequestValue ::= SEQUENCE { userIdentity [0], oldPasswd [1], newPasswd [2] }`, all optional.
fn parse_passwd_modify(v: Option<&[u8]>) -> Option<PasswdModify> {
    let mut out: PasswdModify = (None, None, None);
    let Some(v) = v else { return Some(out) };
    if v.first() != Some(&0x30) {
        return None;
    }
    let (len, n) = ber_len(&v[1..])?;
    let mut rest = v.get(1 + n..1 + n + len)?;
    while !rest.is_empty() {
        let tag = rest[0];
        let (l, m) = ber_len(&rest[1..])?;
        let val = String::from_utf8(rest.get(1 + m..1 + m + l)?.to_vec()).ok()?;
        match tag {
            0x80 => out.0 = Some(val),
            0x81 => out.1 = Some(val),
            0x82 => out.2 = Some(val),
            _ => return None,
        }
        rest = &rest[1 + m + l..];
    }
    Some(out)
}

/// `PasswdModifyResponseValue ::= SEQUENCE { genPasswd [0] OCTET STRING OPTIONAL }`
fn encode_generated(pw: &str) -> Vec<u8> {
    let mut inner = vec![0x80];
    ber_put_len(&mut inner, pw.len());
    inner.extend(pw.as_bytes());
    let mut out = vec![0x30];
    ber_put_len(&mut out, inner.len());
    out.extend(inner);
    out
}

/// Password Policy control (draft-behera-ldap-password-policy-10 §6), as ldap3_proto's
/// `PasswordPolicyRequest` on the request side.
const PPOLICY_OID: &str = "1.3.6.1.4.1.42.2.27.8.5.1";

/// The response control: `PasswordPolicyResponseValue`, with `error` = changeAfterReset(2) when
/// the password must be changed, else an empty sequence. The draft's ASN.1 has no tagging line,
/// so `error` is written with implicit tags (`[1]` primitive, `81 01 02`), which is what
/// OpenLDAP's libldap and SSSD read (talaan-e2e).
fn ppolicy_control(must_change: bool) -> LdapControl {
    let mut inner = vec![];
    if must_change {
        inner.extend([0x81, 0x01, 0x02]);
    }
    let mut value = vec![0x30];
    ber_put_len(&mut value, inner.len());
    value.extend(inner);
    LdapControl::Unknown {
        oid: PPOLICY_OID.into(),
        criticality: false,
        value: Some(value),
    }
}

/// SASL PLAIN (RFC 4616): `authzid \0 authcid \0 passwd`. The login may be a DN (`dn:...`),
/// `u:name` or a plain name.
fn sasl_plain(creds: &[u8]) -> Option<(String, String)> {
    let s = std::str::from_utf8(creds).ok()?;
    let mut parts = s.split('\0');
    let (authz, authc, pw) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || authc.is_empty() {
        return None;
    }
    let login = authc
        .strip_prefix("dn:")
        .or_else(|| authc.strip_prefix("u:"))
        .unwrap_or(authc)
        .to_string();
    // Acting as someone else (authzid) is not supported; it must be empty or the same login.
    if !authz.is_empty() && authz != authc {
        return None;
    }
    Some((login, pw.to_string()))
}

/// What the session loop should do after a request.
enum After {
    Continue,
    Close,
    #[cfg_attr(not(feature = "tls"), allow(dead_code))]
    StartTls,
}

/// The entries one search answer carries, its result code, and the paged-results control:
/// at most the client's `sizelimit` when not paging. A cut by the server's limits (`ended`) is
/// sizeLimitExceeded or timeLimitExceeded (RFC 4511 §4.5.1).
fn shape_results(
    mut entries: Vec<Entry>,
    ended: SearchEnd,
    sizelimit: usize,
) -> (Vec<Entry>, LdapResultCode) {
    let mut code = match ended {
        SearchEnd::Complete => LdapResultCode::Success,
        SearchEnd::SizeLimit => LdapResultCode::SizeLimitExceeded,
        SearchEnd::TimeLimit => LdapResultCode::TimeLimitExceeded,
    };
    if sizelimit > 0 && entries.len() > sizelimit {
        entries.truncate(sizelimit);
        if code == LdapResultCode::Success {
            code = LdapResultCode::SizeLimitExceeded;
        }
    }
    (entries, code)
}

/// One page of a paged result (RFC 2696). `entries` is the whole result in the sort order, as
/// the search returned it (after the size cap and the client's sizelimit). The page starts after
/// the entry whose sort key is `after` (None: the first page) and holds at most `size` entries;
/// `sizelimit` (0: none) caps the whole result, as it does without paging. Returns the page, its result code, the result's size (the entry count, used as the control's
/// estimate), and the sort key of the page's last entry when more pages follow.
fn page_of(
    mut entries: Vec<Entry>,
    mut ended: SearchEnd,
    after: Option<&[u8]>,
    size: usize,
    sizelimit: usize,
) -> (Vec<Entry>, LdapResultCode, usize, Option<Vec<u8>>) {
    entries.sort_by(|a, b| paging::sort_key_cmp(&a.dn, b.dn.as_bytes()));
    if sizelimit > 0 && entries.len() > sizelimit {
        entries.truncate(sizelimit);
        if ended == SearchEnd::Complete {
            ended = SearchEnd::SizeLimit;
        }
    }
    let start = after.map_or(0, |key| {
        entries.partition_point(|e| paging::sort_key_cmp(&e.dn, key) != std::cmp::Ordering::Greater)
    });
    let total = entries.len();
    let end = (start + size).min(total);
    let more = end > start && end < total && ended != SearchEnd::TimeLimit;
    let next = more.then(|| entries[end - 1].dn.as_bytes().to_vec());
    let page: Vec<Entry> = entries.into_iter().skip(start).take(end - start).collect();
    let mut code = match ended {
        SearchEnd::Complete => LdapResultCode::Success,
        SearchEnd::SizeLimit => LdapResultCode::SizeLimitExceeded,
        SearchEnd::TimeLimit => LdapResultCode::TimeLimitExceeded,
    };
    // A size cut is reported once, on the last page.
    if more && code == LdapResultCode::SizeLimitExceeded {
        code = LdapResultCode::Success;
    }
    (page, code, total, next)
}

/// Every request field except msgid, cookie and pageSize (RFC 2696 section 3), plus the
/// principal: a page must repeat them exactly. The as-of control is pinned by the cookie instead.
fn request_context(s: &LdapSearchRequest, manage_dsa_it: bool, who: &Principal) -> [u8; 32] {
    paging::context(&(
        &s.base,
        &s.scope,
        &s.aliases,
        s.sizelimit,
        s.timelimit,
        s.typesonly,
        &s.filter,
        &s.attrs,
        manage_dsa_it,
        who,
    ))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// One page of a paged search (RFC 2696): the entries, the continuation references, the result
/// code and the paged-results control. Page 1 pins the snapshot (the head, or the as-of
/// control's sequence or time) into the cookie; later pages read that snapshot, from the live
/// index while it is still the head and from history once it has moved, and wait a little if
/// this member has not applied it yet.
#[allow(clippy::too_many_arguments)]
async fn paged_reply(
    dir: &Arc<Directory>,
    who: &Principal,
    s: &LdapSearchRequest,
    filter: &Filter,
    scope: Scope,
    ctl: &SearchControls,
    size: usize,
    cookie: &[u8],
    opts: &Options,
) -> Result<(Vec<Entry>, Vec<String>, LdapResultCode, LdapControl), LdapResult> {
    let size = size.min(paging::MAX_PAGE_SIZE);
    let ctx = request_context(s, ctl.manage_dsa_it, who);
    let as_of = paging::as_of_digest(ctl.as_of_raw.as_deref());
    let pin = if cookie.is_empty() {
        // Store reads run on a blocking thread, never on the async workers.
        let (d, asof) = (dir.clone(), ctl.as_of);
        let seq = blocking(move || match asof {
            None => d.store().head().map_err(DirError::from),
            Some(AsOf::Seq(n)) => Ok(n.min(d.store().head().map_err(DirError::from)?)),
            Some(AsOf::TimeMs(t)) => d.store().seq_at_time(t).map_err(DirError::from),
        })
        .await
        .map_err(|e| paged_error(&e))?;
        paging::Pin {
            seq,
            issued: unix_now(),
            as_of,
            ctx,
            after: vec![],
        }
    } else {
        let pin = opts.paging.open(cookie, unix_now()).map_err(|e| match e {
            paging::CookieError::Invalid => result(
                LdapResultCode::UnwillingToPerform,
                "paged results cookie invalid; start the search again",
            ),
            paging::CookieError::Expired => result(
                LdapResultCode::UnwillingToPerform,
                "paged search expired; start again",
            ),
        })?;
        // Strict: the as-of control must be the same on every page of one search, or absent on all.
        if pin.as_of != as_of {
            return Err(result(
                LdapResultCode::ProtocolError,
                "as-of control differs from the search that issued this paged result",
            ));
        }
        if pin.ctx != ctx {
            return Err(result(
                LdapResultCode::UnwillingToPerform,
                "paged results cookie invalid; start the search again",
            ));
        }
        let d = dir.clone();
        if !opts
            .paging
            .caught_up(pin.seq, move || d.store().head().unwrap_or(0))
            .await
        {
            return Err(result(
                LdapResultCode::Busy,
                "this server has not applied the search's snapshot yet; retry",
            ));
        }
        pin
    };
    let (d, p, base, attrs) = (dir.clone(), who.clone(), s.base.clone(), s.attrs.clone());
    let (filter, seq, manage) = (filter.clone(), pin.seq, ctl.manage_dsa_it);
    let first_page = pin.after.is_empty();
    let (entries, refs, ended, replayed) = blocking(move || {
        // A page whose snapshot is the current head reads the live state: the same data, through
        // the indexes. Heads only grow and a write's event and its effect commit together, so a
        // write that the live read saw moves the head before the second read; then the page is
        // read from the snapshot instead.
        if d.store().head().map_err(DirError::from)? == seq {
            let (e, r, t) =
                d.search_bounded(&p, &base, scope, &filter, &attrs, None, manage, true)?;
            if d.store().head().map_err(DirError::from)? == seq {
                return Ok((e, r, t, false));
            }
        }
        let (e, r, t) = d.search_bounded(
            &p,
            &base,
            scope,
            &filter,
            &attrs,
            Some(AsOf::Seq(seq)),
            manage,
            true,
        )?;
        Ok((e, r, t, true))
    })
    .await
    .map_err(|e| paged_error(&e))?;
    if replayed {
        opts.paging.count_fallback(seq);
    }
    // Continuation references are read from current state (core has no as-of for them), so they
    // are returned on the first page only and not repeated on every page.
    let refs = if first_page { refs } else { vec![] };
    let sizelimit = usize::try_from(s.sizelimit).unwrap_or(0);
    let after = (!pin.after.is_empty()).then_some(pin.after.as_slice());
    let (page, code, total, next) = page_of(entries, ended, after, size, sizelimit);
    let cookie = match next {
        None => vec![],
        Some(after) => opts
            .paging
            .seal(&paging::Pin { after, ..pin })
            .ok_or_else(|| {
                result(
                    LdapResultCode::UnwillingToPerform,
                    "paged results: a sort key is too long for a cookie",
                )
            })?,
    };
    let ctrl = LdapControl::SimplePagedResults {
        size: total as i64,
        cookie,
    };
    Ok((page, refs, code, ctrl))
}

/// An error from a paged search's reads. History that `talaan compact` removed while a walk was
/// running means the walk has to start again, so it gets unwillingToPerform with that instruction.
fn paged_error(e: &DirError) -> LdapResult {
    match e {
        DirError::Unwilling(m) if m.contains("talaan compact") => result(
            LdapResultCode::UnwillingToPerform,
            "paged search: history it needs was compacted; start the search again",
        ),
        e => error_result(e),
    }
}

/// Handle one request.
async fn process(
    dir: &Arc<Directory>,
    who: &mut Principal,
    c: Client,
    t: Transport,
    opts: &Options,
    cert: Option<&str>,
    req: LdapMsg,
) -> (&'static str, Vec<LdapMsg>, After) {
    let id = req.msgid;
    // A bind that fails at any step (throttled, refused, TLS required) leaves the connection
    // anonymous. A successful bind sets the identity below.
    if matches!(req.op, LdapOp::BindRequest(_)) {
        *who = Principal::Anonymous;
    }
    if !matches!(req.op, LdapOp::UnbindRequest | LdapOp::AbandonRequest(_))
        && let Err(e) = dir.throttle(&c)
    {
        return (
            "throttled",
            error_for(&req.op, id, error_result(&e)),
            After::Continue,
        );
    }
    // Abandon and unbind have no response; unbind must still close the connection.
    if !matches!(req.op, LdapOp::UnbindRequest | LdapOp::AbandonRequest(_)) {
        let reads = match req.op {
            LdapOp::SearchRequest(_) => SEARCH_CONTROLS,
            _ => &[],
        };
        if let Err(res) = refuse_critical(&req.ctrl, reads) {
            return ("refused", error_for(&req.op, id, res), After::Continue);
        }
    }
    let d = dir.clone();
    match req.op {
        LdapOp::BindRequest(b) => {
            let ppolicy = req
                .ctrl
                .iter()
                .any(|c| matches!(c, LdapControl::PasswordPolicyRequest { .. }));
            let res = match b.cred {
                LdapBindCred::Simple(pw) => {
                    if opts.require_tls_for_bind && !c.tls && !pw.is_empty() {
                        result(
                            LdapResultCode::ConfidentialityRequired,
                            "use LDAPS or StartTLS before sending a password",
                        )
                    } else {
                        let r =
                            blocking(move || d.bind_via_transport(&c, "ldap", t, &b.dn, &pw)).await;
                        *who = r.clone().unwrap_or(Principal::Anonymous);
                        outcome(&r)
                    }
                }
                LdapBindCred::SASL(s) if s.mechanism.eq_ignore_ascii_case("EXTERNAL") => match cert
                {
                    None => result(
                        LdapResultCode::InappropriateAuthentication,
                        "SASL EXTERNAL needs a client certificate (LDAPS or StartTLS, with client_ca configured)",
                    ),
                    Some(login) => {
                        let target = d.login_dn(login);
                        // An authorization identity, if given, must be the certificate's own.
                        let authz = String::from_utf8_lossy(&s.credentials).to_string();
                        let wanted = authz
                            .strip_prefix("dn:")
                            .or_else(|| authz.strip_prefix("u:"))
                            .unwrap_or(&authz)
                            .to_string();
                        if !wanted.is_empty()
                            && talaan_core::domain::dn::normalize(&d.login_dn(&wanted)).ok()
                                != talaan_core::domain::dn::normalize(&target).ok()
                        {
                            result(
                                LdapResultCode::InvalidCredentials,
                                "authorization identity does not match the certificate",
                            )
                        } else {
                            let r = blocking(move || d.bind_external(&target)).await;
                            *who = r.clone().unwrap_or(Principal::Anonymous);
                            outcome(&r)
                        }
                    }
                },
                LdapBindCred::SASL(s) if s.mechanism.eq_ignore_ascii_case("PLAIN") => {
                    if !c.tls {
                        result(
                            LdapResultCode::ConfidentialityRequired,
                            "SASL PLAIN needs LDAPS or StartTLS",
                        )
                    } else if let Some((login, pw)) = sasl_plain(&s.credentials) {
                        let r = blocking(move || {
                            d.bind_via_transport(&c, "ldap", t, &d.login_dn(&login), &pw)
                        })
                        .await;
                        *who = r.clone().unwrap_or(Principal::Anonymous);
                        outcome(&r)
                    } else {
                        result(
                            LdapResultCode::InvalidCredentials,
                            "malformed SASL PLAIN credentials",
                        )
                    }
                }
                _ => {
                    *who = Principal::Anonymous;
                    result(
                        LdapResultCode::AuthMethodNotSupported,
                        "supported: simple, SASL PLAIN (over TLS)",
                    )
                }
            };
            // Only for a bind that succeeded: a wrong password gets the same reply whatever the
            // account's state. Every credential arm has set `who`, so one check covers them all.
            let ctrl = if ppolicy && res.code == LdapResultCode::Success {
                let must = match &*who {
                    Principal::User(dn) => {
                        let (d, dn) = (dir.clone(), dn.clone());
                        // A failed lookup sends no control rather than a wrong "all fine"; core
                        // refuses the user's other operations with the same error. Not unit-tested:
                        // a read that keeps failing makes the bind itself fail first.
                        blocking(move || d.try_must_change_password(&dn)).await.ok()
                    }
                    _ => Some(false),
                };
                must.map(ppolicy_control).into_iter().collect()
            } else {
                vec![]
            };
            (
                "bind",
                vec![LdapMsg {
                    msgid: id,
                    op: LdapOp::BindResponse(LdapBindResponse {
                        res,
                        saslcreds: None,
                    }),
                    ctrl,
                }],
                After::Continue,
            )
        }
        LdapOp::UnbindRequest => ("unbind", vec![], After::Close),
        LdapOp::SearchRequest(s) => {
            let ctl = match search_controls(&req.ctrl) {
                Ok(x) => x,
                Err(res) => {
                    return (
                        "search",
                        vec![msg(id, LdapOp::SearchResultDone(res))],
                        After::Continue,
                    );
                }
            };
            // RFC 4511 §4.5.1.2 and §4.5.1.3: both limits are INTEGER (0 .. maxInt).
            if s.sizelimit < 0 || s.timelimit < 0 {
                return (
                    "search",
                    vec![msg(
                        id,
                        LdapOp::SearchResultDone(result(
                            LdapResultCode::ProtocolError,
                            "sizeLimit and timeLimit must not be negative",
                        )),
                    )],
                    After::Continue,
                );
            }
            let scope = match s.scope {
                LdapSearchScope::Base => Scope::Base,
                LdapSearchScope::OneLevel => Scope::One,
                LdapSearchScope::Subtree => Scope::Sub,
                LdapSearchScope::Children => Scope::Children,
            };
            let filter = to_filter(&s.filter);
            if let Some((size, cookie)) = ctl.paged.clone() {
                // pageSize 0 abandons the paged result (RFC 2696 section 3): no search runs.
                if size == 0 {
                    let done = LdapMsg {
                        msgid: id,
                        op: LdapOp::SearchResultDone(result(LdapResultCode::Success, "")),
                        ctrl: vec![LdapControl::SimplePagedResults {
                            size: 0,
                            cookie: vec![],
                        }],
                    };
                    return ("search", vec![done], After::Continue);
                }
                let reply = paged_reply(
                    &d,
                    &who.clone(),
                    &s,
                    &filter,
                    scope,
                    &ctl,
                    size,
                    &cookie,
                    opts,
                )
                .await;
                let out =
                    match reply {
                        Ok((entries, refs, code, ctrl)) => {
                            let mut out = Vec::new();
                            for uri in refs {
                                out.push(msg(
                                    id,
                                    LdapOp::SearchResultReference(
                                        ldap3_proto::proto::LdapSearchResultReference {
                                            uris: vec![uri],
                                        },
                                    ),
                                ));
                            }
                            out.extend(entries.into_iter().map(|e| {
                                msg(id, LdapOp::SearchResultEntry(to_wire(e, s.typesonly)))
                            }));
                            out.push(LdapMsg {
                                msgid: id,
                                op: LdapOp::SearchResultDone(result(code, "")),
                                ctrl: vec![ctrl],
                            });
                            out
                        }
                        Err(res) => vec![msg(id, LdapOp::SearchResultDone(res))],
                    };
                return ("search", out, After::Continue);
            }
            let p = who.clone();
            let (as_of, manage) = (ctl.as_of, ctl.manage_dsa_it);
            let r = blocking(move || {
                d.search_bounded(&p, &s.base, scope, &filter, &s.attrs, as_of, manage, false)
            })
            .await;
            let mut out = Vec::new();
            let done = match r {
                Ok((mut entries, refs, ended)) => {
                    // Continuation references for subtrees held by other servers (RFC 3296).
                    for uri in refs {
                        out.push(msg(
                            id,
                            LdapOp::SearchResultReference(
                                ldap3_proto::proto::LdapSearchResultReference { uris: vec![uri] },
                            ),
                        ));
                    }
                    let (page, code) =
                        shape_results(entries, ended, usize::try_from(s.sizelimit).unwrap_or(0));
                    entries = page;
                    out.extend(
                        entries
                            .into_iter()
                            .map(|e| msg(id, LdapOp::SearchResultEntry(to_wire(e, s.typesonly)))),
                    );
                    result(code, "")
                }
                Err(e) => error_result(&e),
            };
            out.push(LdapMsg {
                msgid: id,
                op: LdapOp::SearchResultDone(done),
                ctrl: vec![],
            });
            ("search", out, After::Continue)
        }
        LdapOp::AddRequest(a) => {
            let p = who.clone();
            let r = blocking(move || {
                let mut e = Entry::new(a.dn);
                for at in a.attributes {
                    let (name, vals) = values_in(&at.atype, at.vals)?;
                    e.set(&name, vals);
                }
                d.add(&p, e)
            })
            .await;
            (
                "add",
                vec![msg(id, LdapOp::AddResponse(outcome(&r)))],
                After::Continue,
            )
        }
        LdapOp::ModifyRequest(m) => {
            let p = who.clone();
            let r = blocking(move || {
                let mut mods = Vec::new();
                for ch in m.changes {
                    let (name, vals) = values_in(&ch.modification.atype, ch.modification.vals)?;
                    mods.push(match ch.operation {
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
                After::Continue,
            )
        }
        LdapOp::DelRequest(target) => {
            let p = who.clone();
            let r = blocking(move || d.delete(&p, &target)).await;
            (
                "delete",
                vec![msg(id, LdapOp::DelResponse(outcome(&r)))],
                After::Continue,
            )
        }
        LdapOp::ModifyDNRequest(m) => {
            let p = who.clone();
            let r = blocking(move || {
                d.rename(
                    &p,
                    &m.dn,
                    &m.newrdn,
                    m.deleteoldrdn,
                    m.new_superior.as_deref(),
                )
            })
            .await;
            (
                "modrdn",
                vec![msg(id, LdapOp::ModifyDNResponse(outcome(&r)))],
                After::Continue,
            )
        }
        LdapOp::CompareRequest(cmp) => {
            let p = who.clone();
            let r = blocking(move || {
                let (attr, mut vals) = values_in(&cmp.atype, vec![cmp.val])?;
                d.compare(&p, &cmp.dn, &attr, &vals.remove(0))
            })
            .await;
            let res = match r {
                Ok(true) => result(LdapResultCode::CompareTrue, ""),
                Ok(false) => result(LdapResultCode::CompareFalse, ""),
                Err(e) => error_result(&e),
            };
            (
                "compare",
                vec![msg(id, LdapOp::CompareResult(res))],
                After::Continue,
            )
        }
        LdapOp::ExtendedRequest(x) if x.name == WHOAMI_OID => {
            let authz = match who {
                Principal::Anonymous => String::new(),
                p => format!("dn:{}", p.dn()),
            };
            (
                "whoami",
                vec![msg(
                    id,
                    ext(
                        result(LdapResultCode::Success, ""),
                        Some(authz.into_bytes()),
                    ),
                )],
                After::Continue,
            )
        }
        LdapOp::ExtendedRequest(x) if x.name == PASSWORD_MODIFY_OID => {
            let Some((user, old, new)) = parse_passwd_modify(x.value.as_deref()) else {
                return (
                    "passwd",
                    vec![msg(
                        id,
                        ext(
                            result(
                                LdapResultCode::ProtocolError,
                                "malformed password modify request",
                            ),
                            None,
                        ),
                    )],
                    After::Continue,
                );
            };
            let p = who.clone();
            let r = blocking(move || {
                d.password_modify(&c, &p, user.as_deref(), old.as_deref(), new.as_deref())
            })
            .await;
            let resp = match r {
                Ok(Some(generated)) => ext(
                    result(LdapResultCode::Success, ""),
                    Some(encode_generated(&generated)),
                ),
                Ok(None) => ext(result(LdapResultCode::Success, ""), None),
                Err(e) => ext(error_result(&e), None),
            };
            ("passwd", vec![msg(id, resp)], After::Continue)
        }
        LdapOp::ExtendedRequest(x) if x.name == STARTTLS_OID => {
            #[cfg(feature = "tls")]
            {
                if c.tls {
                    return (
                        "starttls",
                        vec![msg(
                            id,
                            ext(
                                result(LdapResultCode::OperationsError, "already using TLS"),
                                None,
                            ),
                        )],
                        After::Continue,
                    );
                }
                if opts.starttls.is_some() {
                    return (
                        "starttls",
                        vec![msg(id, ext(result(LdapResultCode::Success, ""), None))],
                        After::StartTls,
                    );
                }
            }
            let _ = opts;
            (
                "starttls",
                vec![msg(
                    id,
                    ext(
                        result(LdapResultCode::ProtocolError, "StartTLS is not configured"),
                        None,
                    ),
                )],
                After::Continue,
            )
        }
        LdapOp::ExtendedRequest(x) => (
            "extended",
            vec![msg(
                id,
                ext(
                    result(
                        LdapResultCode::ProtocolError,
                        format!("extended operation {} not supported", x.name),
                    ),
                    None,
                ),
            )],
            After::Continue,
        ),
        LdapOp::AbandonRequest(_) => ("abandon", vec![], After::Continue),
        _ => ("invalid", vec![], After::Close),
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

/// How a session ended: closed, or the client asked to switch to TLS (StartTLS).
enum End<S> {
    Closed,
    #[cfg_attr(not(feature = "tls"), allow(dead_code))]
    StartTls(S),
}

async fn session<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    dir: Arc<Directory>,
    obs: Arc<dyn Observer>,
    c: Client,
    t: Transport,
    opts: Arc<Options>,
    cert: Option<String>,
) -> End<S> {
    let mut framed = Framed::new(stream, Codec::default());
    let mut who = Principal::Anonymous;
    while let Some(item) = framed.next().await {
        let req = match item {
            Ok(req) => req,
            Err(_) => {
                // A frame that cannot be decoded exactly: say why (RFC 4511 4.4.1), then close.
                // Bounded: a peer that never reads must not hold the task.
                let notice = DisconnectionNotice::gen_response(
                    LdapResultCode::ProtocolError,
                    "malformed request",
                );
                let _ =
                    tokio::time::timeout(std::time::Duration::from_secs(1), framed.send(notice))
                        .await;
                return End::Closed;
            }
        };
        let start = Instant::now();
        let (op, responses, after) =
            process(&dir, &mut who, c, t, &opts, cert.as_deref(), req).await;
        obs.ldap_operation(op, &result_label(&responses), start.elapsed().as_secs_f64());
        for r in responses {
            if framed.feed(r).await.is_err() {
                return End::Closed;
            }
        }
        if framed.flush().await.is_err() {
            return End::Closed;
        }
        match after {
            After::Continue => {}
            After::Close => return End::Closed,
            After::StartTls => {
                let parts = framed.into_parts();
                // The client must wait for our answer before starting TLS; buffered bytes
                // would be a protocol violation (and a plaintext injection risk).
                if !parts.read_buf.is_empty() {
                    return End::Closed;
                }
                return End::StartTls(parts.io);
            }
        }
    }
    End::Closed
}

/// Open connections, in total and per IP.
#[derive(Default)]
struct Conns {
    total: AtomicUsize,
    per_ip: Mutex<HashMap<IpAddr, usize>>,
}

struct ConnGuard(Arc<Conns>, IpAddr);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.total.fetch_sub(1, Ordering::SeqCst);
        let mut m = self.0.per_ip.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

impl Conns {
    fn acquire(self: &Arc<Self>, ip: IpAddr, opts: &Options) -> Option<ConnGuard> {
        let mut m = self.per_ip.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(ip).or_insert(0);
        if (opts.max_connections_per_ip > 0 && *n >= opts.max_connections_per_ip)
            || (opts.max_connections > 0
                && self.total.load(Ordering::SeqCst) >= opts.max_connections)
        {
            if *n == 0 {
                m.remove(&ip);
            }
            return None;
        }
        *n += 1;
        self.total.fetch_add(1, Ordering::SeqCst);
        Some(ConnGuard(self.clone(), ip))
    }
}

async fn refuse<S: AsyncRead + AsyncWrite + Unpin>(stream: S) {
    let mut framed = Framed::new(stream, LdapCodec::default());
    let _ = framed
        .send(DisconnectionNotice::gen_response(
            LdapResultCode::Busy,
            "too many connections",
        ))
        .await;
}

/// Accept plain LDAP connections forever. With `opts.starttls` set, clients may upgrade.
pub async fn serve(
    listener: TcpListener,
    dir: Arc<Directory>,
    obs: Arc<dyn Observer>,
    opts: Options,
) {
    let opts = Arc::new(opts);
    let conns = Arc::new(Conns::default());
    loop {
        let Ok((sock, peer)) = listener
            .accept()
            .await
            .inspect_err(|e| tracing::warn!(error = %e, "accept failed"))
        else {
            continue;
        };
        let (dir, obs, opts, conns) = (dir.clone(), obs.clone(), opts.clone(), conns.clone());
        tokio::spawn(async move {
            // The client behind a trusted balancer, before the connection counts or any TLS byte.
            let mut sock = sock;
            let peer = match talaan_proxy::client_addr(&mut sock, peer, &opts.proxy).await {
                Ok(a) => a,
                Err(e) => {
                    tracing::debug!(%peer, error = %e, "PROXY header refused");
                    return;
                }
            };
            let Some(_guard) = conns.acquire(peer.ip(), &opts) else {
                obs.throttled("ldap", "connections");
                return refuse(sock).await;
            };
            obs.ldap_connection(1);
            let c = Client {
                ip: Some(peer.ip()),
                tls: false,
            };
            let end = session(
                sock,
                dir.clone(),
                obs.clone(),
                c,
                Transport::Plain,
                opts.clone(),
                None,
            )
            .await;
            #[cfg(feature = "tls")]
            if let (End::StartTls(sock), Some(acc)) = (end, opts.starttls.clone()) {
                match acc.accept(sock).await {
                    Ok(s) => {
                        let c = Client {
                            ip: Some(peer.ip()),
                            tls: true,
                        };
                        let cert = cert_login(s.get_ref().1);
                        let t = Transport::StartTls;
                        let _ = session(s, dir, obs.clone(), c, t, opts, cert).await;
                    }
                    Err(e) => tracing::debug!(%peer, error = %e, "StartTLS handshake failed"),
                }
            }
            #[cfg(not(feature = "tls"))]
            let _ = end;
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
    opts: Options,
) {
    let opts = Arc::new(opts);
    let conns = Arc::new(Conns::default());
    loop {
        let Ok((sock, peer)) = listener
            .accept()
            .await
            .inspect_err(|e| tracing::warn!(error = %e, "accept failed"))
        else {
            continue;
        };
        let (dir, obs, tls, opts, conns) = (
            dir.clone(),
            obs.clone(),
            tls.clone(),
            opts.clone(),
            conns.clone(),
        );
        tokio::spawn(async move {
            // The client behind a trusted balancer, before the connection counts or any TLS byte.
            let mut sock = sock;
            let peer = match talaan_proxy::client_addr(&mut sock, peer, &opts.proxy).await {
                Ok(a) => a,
                Err(e) => {
                    tracing::debug!(%peer, error = %e, "PROXY header refused");
                    return;
                }
            };
            let Some(_guard) = conns.acquire(peer.ip(), &opts) else {
                obs.throttled("ldap", "connections");
                return;
            };
            obs.ldap_connection(1);
            match tls.accept(sock).await {
                Ok(s) => {
                    let c = Client {
                        ip: Some(peer.ip()),
                        tls: true,
                    };
                    let cert = cert_login(s.get_ref().1);
                    let t = Transport::Ldaps;
                    let _ = session(s, dir, obs.clone(), c, t, opts, cert).await;
                }
                Err(e) => tracing::debug!(%peer, error = %e, "TLS handshake failed"),
            }
            obs.ldap_connection(-1);
        });
    }
}

/// The login a client certificate maps to: its subject's `UID`, else its `CN`.
#[cfg(feature = "tls")]
fn cert_login(conn: &tokio_rustls::rustls::ServerConnection) -> Option<String> {
    let der = conn.peer_certificates()?.first()?;
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref()).ok()?;
    let subject = cert.subject();
    let uid = x509_parser::oid_registry::Oid::from(&[0, 9, 2342, 19200300, 100, 1, 1]).ok()?;
    subject
        .iter_by_oid(&uid)
        .chain(subject.iter_common_name())
        .find_map(|a| a.as_str().ok().map(str::to_string))
}

/// TLS for LDAPS and StartTLS. With `client_ca`, clients may present a certificate signed by
/// that CA (for SASL EXTERNAL); clients without one can still connect and use passwords.
#[cfg(feature = "tls")]
pub fn tls_acceptor(
    cert: &std::path::Path,
    key: &std::path::Path,
    client_ca: Option<&std::path::Path>,
) -> Result<TlsAcceptor, String> {
    use tokio_rustls::rustls::{
        RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        server::WebPkiClientVerifier,
    };
    let read = |p: &std::path::Path| -> Result<Vec<CertificateDer<'static>>, String> {
        CertificateDer::pem_file_iter(p)
            .map_err(|e| format!("{}: {e}", p.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{}: {e}", p.display()))
    };
    let certs = read(cert)?;
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let builder = ServerConfig::builder();
    let cfg = match client_ca {
        Some(ca) => {
            let mut roots = RootCertStore::empty();
            for c in read(ca)? {
                roots.add(c).map_err(|e| format!("{}: {e}", ca.display()))?;
            }
            let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
                .allow_unauthenticated()
                .build()
                .map_err(|e| e.to_string())?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
        }
        None => builder.with_no_client_auth().with_single_cert(certs, key),
    }
    .map_err(|e| e.to_string())?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap3_proto::proto::LdapDerefAliases;

    #[test]
    fn wire_extensible_maps_ad_bit_rules_and_leaves_others_undefined() {
        use ldap3_proto::proto::LdapMatchingRuleAssertion;
        let m = |rule: &str, dn| {
            LdapFilter::Extensible(LdapMatchingRuleAssertion {
                matching_rule: Some(rule.into()),
                type_: Some("userAccountControl".into()),
                match_value: "2".into(),
                dn_attributes: dn,
            })
        };
        assert_eq!(
            to_filter(&m("1.2.840.113556.1.4.803", false)),
            Filter::Bits {
                attr: "userAccountControl".into(),
                mask: 2,
                all: true
            }
        );
        assert_eq!(
            to_filter(&m("1.2.840.113556.1.4.804", false)),
            Filter::Bits {
                attr: "userAccountControl".into(),
                mask: 2,
                all: false
            }
        );
        assert_eq!(
            to_filter(&m("1.2.840.113556.1.4.803", true)),
            Filter::Undefined
        );
        assert_eq!(to_filter(&m("caseExactMatch", false)), Filter::Undefined);
        let no_rule = LdapFilter::Extensible(LdapMatchingRuleAssertion {
            matching_rule: None,
            type_: Some("cn".into()),
            match_value: "x".into(),
            dn_attributes: false,
        });
        assert_eq!(to_filter(&no_rule), Filter::Equal("cn".into(), "x".into()));
    }

    #[test]
    fn password_modify_ber() {
        // SEQUENCE { [0] "uid=a" [2] "new" }
        let req = [
            0x30, 0x0c, 0x80, 0x05, b'u', b'i', b'd', b'=', b'a', 0x82, 0x03, b'n', b'e', b'w',
        ];
        assert_eq!(
            parse_passwd_modify(Some(&req)).unwrap(),
            (Some("uid=a".into()), None, Some("new".into()))
        );
        assert_eq!(parse_passwd_modify(None).unwrap(), (None, None, None));
        assert!(parse_passwd_modify(Some(&[0x04, 0x00])).is_none());
        assert!(
            parse_passwd_modify(Some(&[0x30, 0x05, 0x80, 0x09, b'x'])).is_none(),
            "length past the end"
        );
        assert_eq!(
            encode_generated("pw"),
            vec![0x30, 0x04, 0x80, 0x02, b'p', b'w']
        );
        let long = "x".repeat(200);
        let enc = encode_generated(&long);
        assert_eq!(&enc[..3], &[0x30, 0x81, 0xcb]);
        assert_eq!(ber_len(&enc[1..]).unwrap(), (203, 2));
    }

    #[test]
    fn server_limits_become_result_codes() {
        use LdapResultCode::{SizeLimitExceeded, Success, TimeLimitExceeded};
        let es = |n: usize| -> Vec<Entry> {
            (0..n).map(|i| Entry::new(format!("cn={i},dc=x"))).collect()
        };
        // Not paged: the server's cut, or the client's sizelimit, is sizeLimitExceeded.
        let (e, c) = shape_results(es(5), SearchEnd::SizeLimit, 0);
        assert_eq!((e.len(), c), (5, SizeLimitExceeded));
        let (e, c) = shape_results(es(5), SearchEnd::Complete, 2);
        assert_eq!((e.len(), c), (2, SizeLimitExceeded));
        let (e, c) = shape_results(es(5), SearchEnd::Complete, 0);
        assert_eq!((e.len(), c), (5, Success));
        // A time cut keeps its own code, with what was found.
        let (e, c) = shape_results(es(3), SearchEnd::TimeLimit, 2);
        assert_eq!((e.len(), c), (2, TimeLimitExceeded));
    }

    /// The DNs of a page, for readable assertions.
    fn dns(page: &[Entry]) -> Vec<&str> {
        page.iter().map(|e| e.dn.as_str()).collect()
    }

    #[test]
    fn pages_follow_the_sort_key_and_report_the_size_cut_once() {
        use LdapResultCode::{SizeLimitExceeded, Success, TimeLimitExceeded};
        let es = |n: usize| -> Vec<Entry> {
            (0..n).map(|i| Entry::new(format!("cn={i},dc=x"))).collect()
        };
        // Page 1, then 2 after the last key of each page.
        let (p, c, total, next) = page_of(es(5), SearchEnd::SizeLimit, None, 2, 0);
        assert_eq!(
            (dns(&p), c, total),
            (vec!["cn=0,dc=x", "cn=1,dc=x"], Success, 5)
        );
        let next = next.unwrap();
        let (p, c, _, _) = page_of(es(5), SearchEnd::SizeLimit, Some(&next), 2, 0);
        assert_eq!((dns(&p), c), (vec!["cn=2,dc=x", "cn=3,dc=x"], Success));
        let (p, c, _, next) = page_of(es(5), SearchEnd::SizeLimit, Some(b"cn=3,dc=x"), 2, 0);
        // The last page carries the size cut.
        assert_eq!(
            (dns(&p), c, next),
            (vec!["cn=4,dc=x"], SizeLimitExceeded, None)
        );
        // A time cut ends the paged search with no cookie.
        let (p, c, _, next) = page_of(es(5), SearchEnd::TimeLimit, None, 2, 0);
        assert_eq!((p.len(), c, next), (2, TimeLimitExceeded, None));
        // Complete and fits: Success, no cookie.
        let (p, c, total, next) = page_of(es(3), SearchEnd::Complete, None, 500, 0);
        assert_eq!((p.len(), c, total, next), (3, Success, 3, None));
    }

    #[test]
    fn pages_sort_by_length_then_dn_and_honour_the_client_sizelimit() {
        use LdapResultCode::SizeLimitExceeded;
        let entries = vec![
            Entry::new("cn=10,dc=x"),
            Entry::new("cn=9,dc=x"),
            Entry::new("cn=1,dc=x"),
        ];
        let (p, _, _, _) = page_of(entries.clone(), SearchEnd::Complete, None, 500, 0);
        assert_eq!(dns(&p), vec!["cn=1,dc=x", "cn=9,dc=x", "cn=10,dc=x"]);
        // The client's sizelimit caps the whole result, as it does without paging.
        let (p, c, total, next) = page_of(entries, SearchEnd::Complete, None, 500, 2);
        assert_eq!(
            (dns(&p), c, total, next),
            (vec!["cn=1,dc=x", "cn=9,dc=x"], SizeLimitExceeded, 2, None)
        );
    }

    #[test]
    fn controls_parse_as_of_and_refuse_unknown_critical_ones() {
        use LdapResultCode::{ProtocolError, UnavailableCriticalExtension};
        let as_of = |v: &str| LdapControl::Unknown {
            oid: AS_OF_CONTROL_OID.into(),
            criticality: false,
            value: Some(v.as_bytes().to_vec()),
        };
        let c = search_controls(&[as_of("7")]).ok().unwrap();
        assert_eq!(
            (c.as_of, c.as_of_raw),
            (Some(AsOf::Seq(7)), Some(b"7".to_vec()))
        );
        assert_eq!(
            search_controls(&[as_of("nope")]).err().unwrap().code,
            ProtocolError
        );
        let unknown = |critical| LdapControl::Unknown {
            oid: "1.2.3".into(),
            criticality: critical,
            value: None,
        };
        assert_eq!(
            search_controls(&[unknown(true)]).err().unwrap().code,
            UnavailableCriticalExtension
        );
        assert!(search_controls(&[unknown(false)]).is_ok());
    }

    #[test]
    fn request_context_changes_with_every_field() {
        let base = LdapSearchRequest {
            base: "dc=x".into(),
            scope: LdapSearchScope::Subtree,
            aliases: LdapDerefAliases::Never,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter: LdapFilter::Present("objectClass".into()),
            attrs: vec!["cn".into()],
        };
        let who = Principal::User("uid=a,dc=x".into());
        let c0 = request_context(&base, false, &who);
        assert_eq!(c0, request_context(&base, false, &who));
        let changed = vec![
            LdapSearchRequest {
                base: "dc=y".into(),
                ..base.clone()
            },
            LdapSearchRequest {
                scope: LdapSearchScope::OneLevel,
                ..base.clone()
            },
            LdapSearchRequest {
                aliases: LdapDerefAliases::Always,
                ..base.clone()
            },
            LdapSearchRequest {
                sizelimit: 3,
                ..base.clone()
            },
            LdapSearchRequest {
                timelimit: 3,
                ..base.clone()
            },
            LdapSearchRequest {
                typesonly: true,
                ..base.clone()
            },
            LdapSearchRequest {
                filter: LdapFilter::Present("cn".into()),
                ..base.clone()
            },
            LdapSearchRequest {
                attrs: vec![],
                ..base.clone()
            },
        ];
        for s in &changed {
            assert_ne!(request_context(s, false, &who), c0);
        }
        assert_ne!(request_context(&base, true, &who), c0);
        assert_ne!(
            request_context(&base, false, &Principal::User("uid=b,dc=x".into())),
            c0
        );
        assert_ne!(request_context(&base, false, &Principal::Anonymous), c0);
    }

    #[test]
    fn sasl_plain_parsing() {
        assert_eq!(
            sasl_plain(b"\0juan\0pw").unwrap(),
            ("juan".into(), "pw".into())
        );
        assert_eq!(sasl_plain(b"\0dn:uid=a,dc=x\0pw").unwrap().0, "uid=a,dc=x");
        assert_eq!(sasl_plain(b"u:juan\0u:juan\0pw").unwrap().0, "juan");
        assert!(
            sasl_plain(b"admin\0juan\0pw").is_none(),
            "acting as someone else is refused"
        );
        assert!(sasl_plain(b"juan\0pw").is_none());
    }
}

#[cfg(test)]
mod ppolicy_tests {
    use super::*;
    use bytes::BytesMut;
    use ldap3_proto::proto::LdapDerefAliases;
    use ldap3_proto::proto::{LdapBindRequest, SaslCredentials};
    use talaan_core::domain::event::replay;
    use talaan_core::{DirectoryEvent, EntryStore, PendingEvent, StoreError};
    use tokio_util::codec::Encoder;

    /// The simplest correct store: the log, with the projection rebuilt on every read.
    #[derive(Default)]
    struct MemStore {
        log: Mutex<Vec<DirectoryEvent>>,
    }

    impl MemStore {
        fn state(&self) -> std::collections::BTreeMap<String, Entry> {
            replay(self.log.lock().unwrap().iter())
        }
    }

    impl EntryStore for MemStore {
        fn get(&self, dn: &str) -> Result<Option<Entry>, StoreError> {
            Ok(self.state().get(dn).cloned())
        }
        fn all(&self) -> Result<Vec<Entry>, StoreError> {
            Ok(self.state().into_values().collect())
        }
        fn has_children(&self, dn: &str) -> Result<bool, StoreError> {
            Ok(self
                .state()
                .keys()
                .any(|k| talaan_core::domain::dn::parent(k) == Some(dn)))
        }
        fn commit_batch(&self, evs: Vec<PendingEvent>) -> Result<Vec<DirectoryEvent>, StoreError> {
            let mut log = self.log.lock().unwrap();
            let mut out = vec![];
            for p in evs {
                let ev = DirectoryEvent {
                    seq: log.len() as u64 + 1,
                    at_ms: p.at_ms,
                    actor: p.actor,
                    dn: p.dn,
                    kind: p.kind,
                    entry: p.entry,
                    from: p.from,
                };
                log.push(ev.clone());
                out.push(ev);
            }
            Ok(out)
        }
        fn import(&self, ev: &DirectoryEvent) -> Result<(), StoreError> {
            let mut log = self.log.lock().unwrap();
            if ev.seq != log.len() as u64 + 1 {
                return Err(StoreError("gap".into()));
            }
            log.push(ev.clone());
            Ok(())
        }
        fn head(&self) -> Result<u64, StoreError> {
            Ok(self.log.lock().unwrap().len() as u64)
        }
        fn events_after(
            &self,
            after: u64,
            limit: usize,
        ) -> Result<Vec<DirectoryEvent>, StoreError> {
            Ok(self
                .log
                .lock()
                .unwrap()
                .iter()
                .filter(|e| e.seq > after)
                .take(limit)
                .cloned()
                .collect())
        }
        fn seq_at_time(&self, at_ms: u64) -> Result<u64, StoreError> {
            Ok(self
                .log
                .lock()
                .unwrap()
                .iter()
                .filter(|e| e.at_ms <= at_ms)
                .map(|e| e.seq)
                .max()
                .unwrap_or(0))
        }
        fn entries_at(&self, seq: u64) -> Result<Vec<Entry>, StoreError> {
            Ok(
                replay(self.log.lock().unwrap().iter().filter(|e| e.seq <= seq))
                    .into_values()
                    .collect(),
            )
        }
        fn history(&self, dn: &str) -> Result<Vec<DirectoryEvent>, StoreError> {
            Ok(self
                .log
                .lock()
                .unwrap()
                .iter()
                .filter(|e| e.dn == dn || e.from.as_deref() == Some(dn))
                .cloned()
                .collect())
        }
        fn count(&self) -> Result<u64, StoreError> {
            Ok(self.state().len() as u64)
        }
    }

    type LiveHook = Box<dyn FnOnce(&MemStore) + Send>;

    /// A MemStore that counts the reads a paged search makes: `as_of_reads` against a snapshot
    /// (replayed when the filter has no index), `live_reads` against the current state. It can
    /// also fail `head` or answer snapshot reads as compacted.
    #[derive(Default)]
    struct Probe {
        inner: MemStore,
        as_of_reads: std::sync::atomic::AtomicUsize,
        live_reads: std::sync::atomic::AtomicUsize,
        fail_head: std::sync::atomic::AtomicBool,
        compacted: std::sync::atomic::AtomicBool,
        /// Runs once, inside the next live `candidates` read (a write landing mid-search).
        during_live: Mutex<Option<LiveHook>>,
    }

    impl Probe {
        fn count(c: &std::sync::atomic::AtomicUsize) -> usize {
            c.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn bump(c: &std::sync::atomic::AtomicUsize) {
            c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn compacted_error() -> StoreError {
            StoreError("compacted: history before seq 1 was removed by `talaan compact`".into())
        }
    }

    impl EntryStore for Probe {
        fn get(&self, dn: &str) -> Result<Option<Entry>, StoreError> {
            self.inner.get(dn)
        }
        fn all(&self) -> Result<Vec<Entry>, StoreError> {
            Self::bump(&self.live_reads);
            self.inner.all()
        }
        fn candidates(
            &self,
            base: &str,
            scope: Scope,
            filter: &Filter,
        ) -> Result<Vec<Entry>, StoreError> {
            Self::bump(&self.live_reads);
            if let Some(hook) = self.during_live.lock().unwrap().take() {
                hook(&self.inner);
            }
            self.inner.candidates(base, scope, filter)
        }
        fn has_children(&self, dn: &str) -> Result<bool, StoreError> {
            self.inner.has_children(dn)
        }
        fn commit_batch(&self, evs: Vec<PendingEvent>) -> Result<Vec<DirectoryEvent>, StoreError> {
            self.inner.commit_batch(evs)
        }
        fn import(&self, ev: &DirectoryEvent) -> Result<(), StoreError> {
            self.inner.import(ev)
        }
        fn head(&self) -> Result<u64, StoreError> {
            if self.fail_head.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StoreError("head unavailable".into()));
            }
            self.inner.head()
        }
        fn events_after(
            &self,
            after: u64,
            limit: usize,
        ) -> Result<Vec<DirectoryEvent>, StoreError> {
            self.inner.events_after(after, limit)
        }
        fn seq_at_time(&self, at_ms: u64) -> Result<u64, StoreError> {
            self.inner.seq_at_time(at_ms)
        }
        fn candidates_at(
            &self,
            seq: u64,
            base: &str,
            scope: Scope,
            filter: &Filter,
        ) -> Result<Vec<Entry>, StoreError> {
            Self::bump(&self.as_of_reads);
            if self.compacted.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(Self::compacted_error());
            }
            self.inner.candidates_at(seq, base, scope, filter)
        }
        fn entries_at(&self, seq: u64) -> Result<Vec<Entry>, StoreError> {
            Self::bump(&self.as_of_reads);
            if self.compacted.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(Self::compacted_error());
            }
            self.inner.entries_at(seq)
        }
        fn history(&self, dn: &str) -> Result<Vec<DirectoryEvent>, StoreError> {
            self.inner.history(dn)
        }
        fn count(&self) -> Result<u64, StoreError> {
            self.inner.count()
        }
    }

    const SUFFIX: &str = "dc=x";
    const ADMIN: &str = "cn=admin,dc=x";
    const ADMIN_PW: &str = "admin-password-long";
    const BOB: &str = "uid=bob,ou=people,dc=x";
    const ANN: &str = "uid=ann,ou=people,dc=x";

    fn person(uid: &str) -> Entry {
        Entry::new(format!("uid={uid},ou=people,dc=x"))
            .with("objectClass", &["inetOrgPerson"])
            .with("cn", &[uid])
            .with("sn", &[uid])
            .with("userPassword", &[&format!("{uid}-password")])
    }

    /// Bob was reset by the admin with must-change on; Ann is an ordinary user.
    fn directory() -> Arc<Directory> {
        directory_over(Arc::new(MemStore::default()))
    }

    fn directory_over(store: Arc<dyn EntryStore>) -> Arc<Directory> {
        let d = Directory::new(store, vec![], SUFFIX, ADMIN, ADMIN_PW)
            .unwrap()
            .with_enforce_must_change(true);
        d.bootstrap(&[SUFFIX.into()]).unwrap();
        let a = Principal::Admin(ADMIN.into());
        d.add(&a, person("bob")).unwrap();
        d.add(&a, person("ann")).unwrap();
        d.reset_password(&a, BOB, Some("bob-reset-pass-1"), true)
            .unwrap();
        assert!(d.must_change_password(BOB));
        assert!(!d.must_change_password(ANN));
        Arc::new(d)
    }

    fn all_people_search() -> LdapSearchRequest {
        LdapSearchRequest {
            base: SUFFIX.into(),
            scope: LdapSearchScope::Subtree,
            aliases: LdapDerefAliases::Never,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter: LdapFilter::Present("objectClass".into()),
            attrs: vec![],
        }
    }

    /// Run one page of `s` with `cookie`; returns the page's DNs, the next cookie and the code.
    async fn page(
        d: &Arc<Directory>,
        who: &Principal,
        s: &LdapSearchRequest,
        size: i64,
        cookie: Vec<u8>,
        opts: &Options,
    ) -> Result<(Vec<String>, Vec<u8>, LdapResultCode), LdapResult> {
        let ctl = search_controls(&[LdapControl::SimplePagedResults { size, cookie }])
            .ok()
            .unwrap();
        let (size, cookie) = ctl.paged.clone().unwrap();
        let (entries, _, code, ctrl) = paged_reply(
            d,
            who,
            s,
            &to_filter(&s.filter),
            Scope::Sub,
            &ctl,
            size,
            &cookie,
            opts,
        )
        .await?;
        let LdapControl::SimplePagedResults { cookie, .. } = ctrl else {
            panic!("a page always carries the paged control");
        };
        Ok((entries.into_iter().map(|e| e.dn).collect(), cookie, code))
    }

    #[tokio::test]
    async fn paged_results_pin_the_snapshot_and_refuse_edited_cookies() {
        let d = directory();
        let a = Principal::Admin(ADMIN.into());
        let s = all_people_search();
        let opts = Options::default();
        for uid in ["c1", "c2", "c3", "c4", "c5"] {
            d.add(&a, person(uid)).unwrap();
        }
        let before = d
            .search_bounded(
                &a,
                SUFFIX,
                Scope::Sub,
                &to_filter(&s.filter),
                &[],
                None,
                false,
                false,
            )
            .unwrap()
            .0;
        let (first, cookie, code) = page(&d, &a, &s, 2, vec![], &opts).await.unwrap();
        assert_eq!(
            (first.len(), code, cookie.is_empty()),
            (2, LdapResultCode::Success, false)
        );
        // A write between pages: the rest of the result still comes from the page-1 snapshot.
        d.add(&a, person("zed")).unwrap();
        let mut seen = first;
        let mut cookie = cookie;
        // Tampering with the cookie is refused, not answered.
        let mut bad = cookie.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(
            page(&d, &a, &s, 2, bad, &opts).await.err().unwrap().code,
            LdapResultCode::UnwillingToPerform
        );
        // A different request with the cookie is refused (its context differs).
        let other = LdapSearchRequest {
            typesonly: true,
            ..s.clone()
        };
        assert_eq!(
            page(&d, &a, &other, 2, cookie.clone(), &opts)
                .await
                .err()
                .unwrap()
                .code,
            LdapResultCode::UnwillingToPerform
        );
        // A different principal with the cookie is refused too.
        let ann = Principal::User(ANN.into());
        assert_eq!(
            page(&d, &ann, &s, 2, cookie.clone(), &opts)
                .await
                .err()
                .unwrap()
                .code,
            LdapResultCode::UnwillingToPerform
        );
        // Pages in turn: each DN once, no zed (added after page 1), the whole snapshot.
        loop {
            let (dns, next, _) = page(&d, &a, &s, 2, cookie, &opts).await.unwrap();
            seen.extend(dns);
            cookie = next;
            if cookie.is_empty() {
                break;
            }
        }
        let mut unique = seen.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), seen.len(), "no duplicates");
        assert!(
            !seen.iter().any(|dn| dn.contains("zed")),
            "zed was added after page 1"
        );
        assert_eq!(seen.len(), before.len());
    }

    /// Walk `s` to the end, `size` entries a page; `between` runs before each page after the first.
    async fn walk_all(
        d: &Arc<Directory>,
        who: &Principal,
        s: &LdapSearchRequest,
        size: i64,
        opts: &Options,
        mut between: impl FnMut(&Arc<Directory>),
    ) -> (Vec<String>, usize) {
        let mut seen = vec![];
        let mut cookie = vec![];
        let mut pages = 0;
        loop {
            if pages > 0 {
                between(d);
            }
            let (dns, next, _) = page(d, who, s, size, cookie, opts).await.unwrap();
            pages += 1;
            seen.extend(dns);
            cookie = next;
            if cookie.is_empty() {
                return (seen, pages);
            }
        }
    }

    /// A 10,000-event history: one add per entry, written straight into the log.
    fn long_history() -> Arc<Probe> {
        let probe = Arc::new(Probe::default());
        {
            let mut log = probe.inner.log.lock().unwrap();
            for i in 0..10_000u32 {
                let seq = log.len() as u64 + 1;
                let dn = format!("uid=h{i:05},ou=people,dc=x");
                let entry = Entry::new(dn.clone())
                    .with("objectClass", &["inetOrgPerson"])
                    .with("cn", &["h"])
                    .with("sn", &["h"]);
                log.push(DirectoryEvent {
                    seq,
                    at_ms: 0,
                    actor: ADMIN.into(),
                    dn,
                    kind: talaan_core::domain::event::EventKind::Added,
                    entry: Some(entry),
                    from: None,
                });
            }
        }
        probe
    }

    /// Unindexed filter (objectClass=*) over 10k events: reads against the snapshot, with and
    /// without writes between pages. The counts are printed (run with --nocapture).
    #[tokio::test]
    async fn paged_walk_over_a_10k_event_history_reads() {
        let probe = long_history();
        let d = directory_over(probe.clone());
        let a = Principal::Admin(ADMIN.into());
        let s = all_people_search();
        let opts = Options::default();
        let total = d
            .search_bounded(
                &a,
                SUFFIX,
                Scope::Sub,
                &to_filter(&s.filter),
                &[],
                None,
                false,
                false,
            )
            .unwrap()
            .0
            .len();

        let (as_of0, live0) = (
            Probe::count(&probe.as_of_reads),
            Probe::count(&probe.live_reads),
        );
        let (seen, pages) = walk_all(&d, &a, &s, 500, &opts, |_| {}).await;
        let (as_of1, live1) = (
            Probe::count(&probe.as_of_reads),
            Probe::count(&probe.live_reads),
        );
        eprintln!(
            "no writes:   pages={pages} snapshot_reads={} live_reads={}",
            as_of1 - as_of0,
            live1 - live0
        );
        assert_eq!(seen.len(), total);
        // Nothing was written during the walk, so every page reads the live index: no replay.
        assert_eq!(as_of1 - as_of0, 0);

        let mut n = 0;
        let mut before_set = d
            .search_bounded(
                &a,
                SUFFIX,
                Scope::Sub,
                &to_filter(&s.filter),
                &[],
                None,
                false,
                false,
            )
            .unwrap()
            .0
            .into_iter()
            .map(|e| e.dn)
            .collect::<Vec<_>>();
        before_set.sort();
        let (seen, pages) = walk_all(&d, &a, &s, 500, &opts, |d| {
            n += 1;
            d.add(
                &a,
                Entry::new(format!("uid=w{n:03},ou=people,dc=x"))
                    .with("objectClass", &["inetOrgPerson"])
                    .with("cn", &["w"])
                    .with("sn", &["w"]),
            )
            .unwrap();
        })
        .await;
        let (as_of2, live2) = (
            Probe::count(&probe.as_of_reads),
            Probe::count(&probe.live_reads),
        );
        eprintln!(
            "with writes: pages={pages} snapshot_reads={} live_reads={}",
            as_of2 - as_of1,
            live2 - live1
        );
        assert_eq!(seen.len(), total, "the walk sees its snapshot only");
        let mut seen = seen;
        seen.sort();
        assert_eq!(
            seen, before_set,
            "the walk returns exactly the pinned result"
        );
        assert!(as_of2 > as_of1, "pages after a write read the snapshot");
    }

    /// Append an Added event for `dn` straight into the log of `store`.
    fn added(store: &MemStore, dn: &str) {
        let mut log = store.log.lock().unwrap();
        let seq = log.len() as u64 + 1;
        let entry = Entry::new(dn)
            .with("objectClass", &["inetOrgPerson"])
            .with("cn", &["late"])
            .with("sn", &["late"]);
        log.push(DirectoryEvent {
            seq,
            at_ms: 0,
            actor: ADMIN.into(),
            dn: dn.into(),
            kind: talaan_core::domain::event::EventKind::Added,
            entry: Some(entry),
            from: None,
        });
    }

    /// A page at the head reads live (no history replay), and as-of control at the head does too.
    #[tokio::test]
    async fn pages_at_the_head_read_the_live_index() {
        let probe = Arc::new(Probe::default());
        let d = directory_over(probe.clone());
        let a = Principal::Admin(ADMIN.into());
        let s = all_people_search();
        let opts = Options::default();
        for uid in ["c1", "c2", "c3", "c4", "c5"] {
            d.add(&a, person(uid)).unwrap();
        }
        let before = Probe::count(&probe.as_of_reads);
        let (seen, pages) = walk_all(&d, &a, &s, 2, &opts, |_| {}).await;
        assert!(pages > 1);
        assert_eq!(
            Probe::count(&probe.as_of_reads),
            before,
            "no writes: no replay"
        );
        // The same walk with an as-of control at the head: still live.
        let head = probe.head().unwrap().to_string();
        let (mut cookie, mut again) = (vec![], vec![]);
        loop {
            let (dns, next, _) = page_asof(&d, &a, &s, 2, cookie, Some(&head), &opts)
                .await
                .unwrap();
            again.extend(dns);
            cookie = next;
            if cookie.is_empty() {
                break;
            }
        }
        assert_eq!(again, seen);
        assert_eq!(
            Probe::count(&probe.as_of_reads),
            before,
            "as-of at the head: no replay"
        );
        assert_eq!(opts.paging.fallbacks(), 0, "live pages are not fallbacks");
    }

    /// A write that lands while a page reads live is not mixed into the page: the head moved,
    /// so the page is read from its snapshot. The hook runs on the first `candidates` call, which
    /// in talaan-core is the referral scan at the start of `search_bounded`, before the main
    /// candidates read. That read then sees the write, and the head check after it sends the page
    /// to the snapshot.
    #[tokio::test]
    async fn a_write_during_a_live_page_falls_back_to_the_snapshot() {
        let probe = Arc::new(Probe::default());
        let d = directory_over(probe.clone());
        let a = Principal::Admin(ADMIN.into());
        let s = all_people_search();
        let opts = Options::default();
        for uid in ["c1", "c2", "c3", "c4", "c5"] {
            d.add(&a, person(uid)).unwrap();
        }
        let mut before: Vec<String> = d
            .search_bounded(
                &a,
                SUFFIX,
                Scope::Sub,
                &to_filter(&s.filter),
                &[],
                None,
                false,
                false,
            )
            .unwrap()
            .0
            .into_iter()
            .map(|e| e.dn)
            .collect();
        before.sort();
        let (first, cookie, _) = page(&d, &a, &s, 2, vec![], &opts).await.unwrap();
        *probe.during_live.lock().unwrap() =
            Some(Box::new(|s: &MemStore| added(s, "uid=late,ou=people,dc=x")));
        let (as_of0, fb0) = (Probe::count(&probe.as_of_reads), opts.paging.fallbacks());
        let (second, cookie, _) = page(&d, &a, &s, 2, cookie, &opts).await.unwrap();
        assert!(
            Probe::count(&probe.as_of_reads) > as_of0,
            "the page fell back to the snapshot"
        );
        assert_eq!(
            opts.paging.fallbacks(),
            fb0 + 1,
            "one fallback for that page"
        );
        let mut seen: Vec<String> = first.into_iter().chain(second).collect();
        let mut cookie = cookie;
        loop {
            let (dns, next, _) = page(&d, &a, &s, 2, cookie, &opts).await.unwrap();
            seen.extend(dns);
            cookie = next;
            if cookie.is_empty() {
                break;
            }
        }
        seen.sort();
        assert_eq!(seen, before, "the pinned result, without the late write");
    }

    /// A delete and a modify between pages, on the replay path: the walk returns exactly the
    /// page-1 snapshot. The deleted entry is still there, and the modified entry has its old value.
    #[tokio::test]
    async fn deletes_and_modifies_between_pages_replay_the_snapshot() {
        let d = directory();
        let a = Principal::Admin(ADMIN.into());
        let s = all_people_search();
        let opts = Options::default();
        for uid in ["c1", "c2", "c3", "c4"] {
            d.add(&a, person(uid)).unwrap();
        }
        let key = |e: &Entry| {
            (
                e.dn.clone(),
                e.get("sn").map(<[String]>::to_vec),
                e.get("cn").map(<[String]>::to_vec),
            )
        };
        let mut expected: Vec<_> = d
            .search_bounded(
                &a,
                SUFFIX,
                Scope::Sub,
                &to_filter(&s.filter),
                &[],
                None,
                false,
                false,
            )
            .unwrap()
            .0
            .iter()
            .map(key)
            .collect();
        expected.sort();
        async fn page_entries(
            d: &Arc<Directory>,
            a: &Principal,
            s: &LdapSearchRequest,
            cookie: Vec<u8>,
            opts: &Options,
        ) -> (Vec<Entry>, Vec<u8>) {
            let ctl = search_controls(&[LdapControl::SimplePagedResults { size: 2, cookie }])
                .ok()
                .unwrap();
            let (size, cookie) = ctl.paged.clone().unwrap();
            let (entries, _, _, ctrl) = paged_reply(
                d,
                a,
                s,
                &to_filter(&s.filter),
                Scope::Sub,
                &ctl,
                size,
                &cookie,
                opts,
            )
            .await
            .unwrap();
            let LdapControl::SimplePagedResults { cookie, .. } = ctrl else {
                panic!("a page always carries the paged control");
            };
            (entries, cookie)
        }
        let (first, mut cookie) = page_entries(&d, &a, &s, vec![], &opts).await;
        let mut walked: Vec<_> = first.iter().map(key).collect();
        // Between pages: delete c1 (before the offset) and change c2's sn (after it).
        let c1 = "uid=c1,ou=people,dc=x";
        let c2 = "uid=c2,ou=people,dc=x";
        d.delete(&a, c1).unwrap();
        d.modify(
            &a,
            c2,
            &[Modification::Replace("sn".into(), vec!["changed".into()])],
        )
        .unwrap();
        let fb0 = opts.paging.fallbacks();
        while !cookie.is_empty() {
            let (entries, next) = page_entries(&d, &a, &s, cookie, &opts).await;
            walked.extend(entries.iter().map(key));
            cookie = next;
        }
        assert!(
            opts.paging.fallbacks() > fb0,
            "the later pages replayed the snapshot"
        );
        walked.sort();
        assert_eq!(walked, expected, "exactly the page-1 snapshot");
        assert!(
            walked.iter().any(|(dn, _, _)| dn == c1),
            "the deleted entry is still returned"
        );
        assert!(
            walked
                .iter()
                .any(|(dn, sn, _)| { dn == c2 && sn.as_deref() == Some(&["c2".to_string()][..]) }),
            "the modified entry has its old value"
        );
    }

    /// A failing head read is an error on page 1, not an empty successful page.
    #[tokio::test]
    async fn a_failing_head_read_is_an_error_not_an_empty_page() {
        let probe = Arc::new(Probe::default());
        let d = directory_over(probe.clone());
        let a = Principal::Admin(ADMIN.into());
        probe
            .fail_head
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let Err(err) = page(&d, &a, &all_people_search(), 2, vec![], &Options::default()).await
        else {
            panic!("the head read failed, so the page must be an error");
        };
        assert_eq!(err.code, LdapResultCode::Other);
    }

    /// Compaction removes history a walk still needs: the next page says to start again.
    #[tokio::test]
    async fn a_walk_that_spans_a_compaction_is_told_to_start_again() {
        let probe = Arc::new(Probe::default());
        let d = directory_over(probe.clone());
        let a = Principal::Admin(ADMIN.into());
        let s = all_people_search();
        let opts = Options::default();
        for uid in ["c1", "c2", "c3"] {
            d.add(&a, person(uid)).unwrap();
        }
        let (_, cookie, _) = page(&d, &a, &s, 2, vec![], &opts).await.unwrap();
        // A write after page 1 means page 2 reads the snapshot, which compaction has removed.
        d.add(&a, person("zed")).unwrap();
        probe
            .compacted
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let err = page(&d, &a, &s, 2, cookie, &opts).await.err().unwrap();
        assert_eq!(err.code, LdapResultCode::UnwillingToPerform);
        assert!(
            err.message.contains("start the search again"),
            "{}",
            err.message
        );
    }

    #[tokio::test]
    async fn paged_as_of_mismatch_is_refused() {
        let d = directory();
        let a = Principal::Admin(ADMIN.into());
        let s = all_people_search();
        let opts = Options::default();
        let (_, cookie, _) = page(&d, &a, &s, 1, vec![], &opts).await.unwrap();
        // A cookie is not reusable with a different as-of control, but it is with none.
        let ctl_with_asof = search_controls(&[
            LdapControl::Unknown {
                oid: AS_OF_CONTROL_OID.into(),
                criticality: false,
                value: Some(b"1".to_vec()),
            },
            LdapControl::SimplePagedResults {
                size: 1,
                cookie: cookie.clone(),
            },
        ])
        .ok()
        .unwrap();
        let (size, cookie_bytes) = ctl_with_asof.paged.clone().unwrap();
        let err = paged_reply(
            &d,
            &a,
            &s,
            &to_filter(&s.filter),
            Scope::Sub,
            &ctl_with_asof,
            size,
            &cookie_bytes,
            &opts,
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.code, LdapResultCode::ProtocolError);
    }

    /// More entries than the clamp, so a huge pageSize really is cut: 100000 asks for every
    /// page at once, and each page must still be at most MAX_PAGE_SIZE rows.
    #[tokio::test]
    async fn page_size_is_clamped_to_500_on_every_page() {
        let d = directory();
        let a = Principal::Admin(ADMIN.into());
        let s = all_people_search();
        let opts = Options::default();
        for i in 0..600 {
            // No password: 600 hashes would make the test slow for nothing.
            let uid = format!("bulk{i:03}");
            let e = Entry::new(format!("uid={uid},ou=people,dc=x"))
                .with("objectClass", &["inetOrgPerson"])
                .with("cn", &[uid.as_str()])
                .with("sn", &[uid.as_str()]);
            d.add(&a, e).unwrap();
        }
        let (first, mut cookie, code) = page(&d, &a, &s, 100_000, vec![], &opts).await.unwrap();
        assert_eq!(code, LdapResultCode::Success);
        assert_eq!(first.len(), paging::MAX_PAGE_SIZE);
        assert!(!cookie.is_empty(), "600 entries: a second page follows");
        let mut seen = first;
        loop {
            let (dns, next, _) = page(&d, &a, &s, 100_000, cookie, &opts).await.unwrap();
            assert!(dns.len() <= paging::MAX_PAGE_SIZE);
            seen.extend(dns);
            cookie = next;
            if cookie.is_empty() {
                break;
            }
        }
        let mut unique = seen.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), seen.len(), "no duplicates across pages");
        assert!(
            seen.len() >= 600,
            "every bulk entry is paged: {}",
            seen.len()
        );
    }

    /// Two members of one cluster hold Paging keys from the same secret, so a cookie made by
    /// one is accepted by the other on the next page.
    #[tokio::test]
    async fn a_cookie_from_one_member_is_accepted_by_another_with_the_same_key() {
        let d = directory();
        let a = Principal::Admin(ADMIN.into());
        let s = all_people_search();
        let member_a = Options {
            paging: Arc::new(Paging::with_key(&[9; 32])),
            ..Options::default()
        };
        let member_b = Options {
            paging: Arc::new(Paging::with_key(&[9; 32])),
            ..Options::default()
        };
        for uid in ["m1", "m2", "m3"] {
            d.add(&a, person(uid)).unwrap();
        }
        let (first, cookie, _) = page(&d, &a, &s, 2, vec![], &member_a).await.unwrap();
        let (second, _, code) = page(&d, &a, &s, 2, cookie.clone(), &member_b)
            .await
            .unwrap();
        assert_eq!(code, LdapResultCode::Success);
        assert!(!second.is_empty());
        assert!(
            second.iter().all(|dn| !first.contains(dn)),
            "page 2 from member B does not repeat page 1 from member A"
        );
        // A member with a different key refuses the same cookie.
        let stranger = Options {
            paging: Arc::new(Paging::with_key(&[8; 32])),
            ..Options::default()
        };
        assert_eq!(
            page(&d, &a, &s, 2, cookie, &stranger)
                .await
                .err()
                .unwrap()
                .code,
            LdapResultCode::UnwillingToPerform
        );
    }

    /// Like `page`, with an as-of control sent alongside (or not, for `None`).
    async fn page_asof(
        d: &Arc<Directory>,
        who: &Principal,
        s: &LdapSearchRequest,
        size: i64,
        cookie: Vec<u8>,
        as_of: Option<&str>,
        opts: &Options,
    ) -> Result<(Vec<String>, Vec<u8>, LdapResultCode), LdapResult> {
        let mut ctrls = vec![LdapControl::SimplePagedResults { size, cookie }];
        if let Some(v) = as_of {
            ctrls.push(LdapControl::Unknown {
                oid: AS_OF_CONTROL_OID.into(),
                criticality: false,
                value: Some(v.as_bytes().to_vec()),
            });
        }
        let ctl = search_controls(&ctrls).ok().unwrap();
        let (size, cookie) = ctl.paged.clone().unwrap();
        let (entries, _, code, ctrl) = paged_reply(
            d,
            who,
            s,
            &to_filter(&s.filter),
            Scope::Sub,
            &ctl,
            size,
            &cookie,
            opts,
        )
        .await?;
        let LdapControl::SimplePagedResults { cookie, .. } = ctrl else {
            panic!("a page always carries the paged control");
        };
        Ok((entries.into_iter().map(|e| e.dn).collect(), cookie, code))
    }

    /// Run a whole search through `process` (the real request path) with a paged control.
    async fn process_search(
        d: &Arc<Directory>,
        who: &mut Principal,
        size: i64,
    ) -> (Vec<LdapMsg>, LdapMsg) {
        let req = LdapMsg {
            msgid: 9,
            op: LdapOp::SearchRequest(all_people_search()),
            ctrl: vec![LdapControl::SimplePagedResults {
                size,
                cookie: vec![],
            }],
        };
        let (_, mut out, _) = process(
            d,
            who,
            Client::default(),
            Transport::Plain,
            &Options::default(),
            None,
            req,
        )
        .await;
        let done = out.pop().unwrap();
        (out, done)
    }

    #[tokio::test]
    async fn page_size_zero_abandons_and_negative_is_a_protocol_error() {
        let d = directory();
        let mut a = Principal::Admin(ADMIN.into());
        // Zero: no entries, success, and the control echoes size 0 with no cookie.
        let (entries, done) = process_search(&d, &mut a, 0).await;
        assert!(entries.is_empty(), "abandon must not return entries");
        let LdapOp::SearchResultDone(res) = done.op else {
            panic!("expected SearchResultDone");
        };
        assert_eq!(res.code, LdapResultCode::Success);
        assert!(matches!(
            done.ctrl.as_slice(),
            [LdapControl::SimplePagedResults { size: 0, cookie }] if cookie.is_empty()
        ));
        // Negative: a protocol error, and nothing else is sent.
        let (entries, done) = process_search(&d, &mut a, -1).await;
        assert!(entries.is_empty());
        let LdapOp::SearchResultDone(res) = done.op else {
            panic!("expected SearchResultDone");
        };
        assert_eq!(res.code, LdapResultCode::ProtocolError);
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        ber_put_len(&mut v, body.len());
        v.extend(body);
        v
    }

    /// A paged control's controlValue: SEQUENCE { size INTEGER (raw bytes), cookie "" }.
    fn paged_value(size: &[u8]) -> Vec<u8> {
        tlv(0x30, &[tlv(0x02, size), tlv(0x04, &[])].concat())
    }

    /// A paged control element, optionally with criticality TRUE.
    fn paged_control(value: &[u8], critical: bool) -> Vec<u8> {
        let mut fields = tlv(0x04, PAGED_OID.as_bytes());
        if critical {
            fields.extend(tlv(0x01, &[0xff]));
        }
        fields.extend(tlv(0x04, value));
        tlv(0x30, &fields)
    }

    /// msgid, SearchRequest over the whole subtree, and the [0] controls (none if `ctrl` is empty).
    fn search_body(ctrl: &[u8]) -> Vec<u8> {
        search_body_limits(ctrl, &[0], &[0])
    }

    /// `search_body` with the sizeLimit and timeLimit contents given as raw bytes.
    fn search_body_limits(ctrl: &[u8], size: &[u8], time: &[u8]) -> Vec<u8> {
        let mut search = tlv(0x04, SUFFIX.as_bytes());
        search.extend(tlv(0x0a, &[2])); // scope: wholeSubtree
        search.extend(tlv(0x0a, &[0])); // derefAliases: never
        search.extend(tlv(0x02, size)); // sizeLimit
        search.extend(tlv(0x02, time)); // timeLimit
        search.extend(tlv(0x01, &[0])); // typesOnly
        search.extend(tlv(0x87, b"objectClass")); // filter: present
        search.extend(tlv(0x30, &[])); // attributes
        let mut body = tlv(0x02, &[9]);
        body.extend(tlv(0x63, &search));
        if !ctrl.is_empty() {
            body.extend(tlv(0xa0, ctrl));
        }
        body
    }

    fn search_frame(ctrl: &[u8]) -> Vec<u8> {
        tlv(0x30, &search_body(ctrl))
    }

    /// True if the connection codec refuses `wire`.
    fn decodes_not(wire: &[u8]) -> bool {
        Codec::default().decode(&mut BytesMut::from(wire)).is_err()
    }

    /// Decode one frame through the connection codec, then run it. None if the codec refuses it.
    async fn serve(wire: &[u8]) -> Option<LdapResultCode> {
        let mut buf = BytesMut::from(wire);
        let req = Codec::default().decode(&mut buf).ok()??;
        assert!(buf.is_empty());
        let mut a = Principal::Admin(ADMIN.into());
        let (_, mut out, _) = process(
            &directory(),
            &mut a,
            Client::default(),
            Transport::Plain,
            &Options::default(),
            None,
            req,
        )
        .await;
        let LdapOp::SearchResultDone(res) = out.pop()?.op else {
            panic!("expected SearchResultDone");
        };
        Some(res.code)
    }

    /// The paged control as a client sends it on the wire, decoded by the connection codec.
    #[tokio::test]
    async fn paged_size_bytes_on_the_wire_are_signed() {
        for (size, want) in [
            (&[0xff][..], LdapResultCode::ProtocolError),       // -1
            (&[0xfe][..], LdapResultCode::ProtocolError),       // -2
            (&[0xff, 0x00][..], LdapResultCode::ProtocolError), // -256
            (&[0x00, 0xff][..], LdapResultCode::Success),       // 255
        ] {
            let wire = search_frame(&paged_control(&paged_value(size), false));
            assert_eq!(serve(&wire).await, Some(want), "pageSize bytes {size:02x?}");
        }
        // paged_value(&[0xff]) is the report's exact controlValue: 30 05 02 01 FF 04 00.
        assert_eq!(
            paged_value(&[0xff]),
            [0x30, 0x05, 0x02, 0x01, 0xff, 0x04, 0x00]
        );
    }

    /// Controls the codec cannot read exactly are refused: never served with a wrong size.
    #[tokio::test]
    async fn paged_controls_that_cannot_be_read_are_refused() {
        // a) two paged controls, the first with an empty INTEGER, the last FF.
        let two = [
            paged_control(&paged_value(&[]), false),
            paged_control(&paged_value(&[0xff]), false),
        ]
        .concat();
        assert!(decodes_not(&search_frame(&two)), "empty INTEGER then FF");
        // b) long-form outer length (30 85 00 00 00 00 LL) around a -1 page size: a valid frame.
        let body = search_body(&paged_control(&paged_value(&[0xff]), false));
        let mut long = vec![0x30, 0x85, 0, 0, 0, 0, body.len() as u8];
        long.extend(&body);
        assert_eq!(
            serve(&long).await,
            Some(LdapResultCode::ProtocolError),
            "long-form length"
        );
        // A 9-byte long-form length is not read: the frame does not decode.
        let mut nine = vec![0x30, 0x89, 0, 0, 0, 0, 0, 0, 0, 0, body.len() as u8];
        nine.extend(&body);
        assert!(decodes_not(&nine), "9-byte long-form length");
        // A paged control with an extra trailing element does not decode.
        let mut extra = tlv(0x04, PAGED_OID.as_bytes());
        extra.extend(tlv(0x04, &paged_value(&[0x02])));
        extra.extend(tlv(0x04, b"extra"));
        let extra = search_frame(&tlv(0x30, &extra));
        assert!(decodes_not(&extra), "extra element after the controlValue");
        // ldap3 also refuses that frame, so check the hand reader on its own.
        assert!(raw_frame(&extra).is_none(), "hand reader: extra element");
        // c) a truncated child after a valid -1 control inside the [0] wrapper.
        let trunc = [
            paged_control(&paged_value(&[0xff]), false),
            vec![0x30, 0x05, 0x04],
        ]
        .concat();
        assert!(
            decodes_not(&search_frame(&trunc)),
            "truncated trailing control"
        );
        // Indefinite length (0x80) is refused too.
        assert!(decodes_not(&[0x30, 0x80, 0, 0]), "indefinite length");
    }

    #[tokio::test]
    async fn two_paged_controls_are_a_protocol_error() {
        let two = [
            paged_control(&paged_value(&[0x02]), false),
            paged_control(&paged_value(&[0x02]), false),
        ]
        .concat();
        assert_eq!(
            serve(&search_frame(&two)).await,
            Some(LdapResultCode::ProtocolError)
        );
    }

    #[tokio::test]
    async fn criticality_does_not_change_the_size() {
        let wire = search_frame(&paged_control(&paged_value(&[0xff]), true));
        assert_eq!(serve(&wire).await, Some(LdapResultCode::ProtocolError));
    }

    #[tokio::test]
    async fn a_search_without_controls_is_unchanged() {
        assert_eq!(
            serve(&search_frame(&[])).await,
            Some(LdapResultCode::Success)
        );
    }

    /// A control element: OID, criticality TRUE when `critical`, and the controlValue if any.
    fn control_el(oid: &str, critical: bool, value: Option<&[u8]>) -> Vec<u8> {
        let mut fields = tlv(0x04, oid.as_bytes());
        if critical {
            fields.extend(tlv(0x01, &[0xff]));
        }
        if let Some(v) = value {
            fields.extend(tlv(0x04, v));
        }
        tlv(0x30, &fields)
    }

    /// An AD DirSync controlValue: SEQUENCE { flags, maxBytes, cookie }.
    fn dirsync_value() -> Vec<u8> {
        tlv(
            0x30,
            &[tlv(0x02, &[0]), tlv(0x02, &[0x10, 0]), tlv(0x04, &[])].concat(),
        )
    }

    const DIRSYNC_OID: &str = "1.2.840.113556.1.4.841";
    const SHOW_DELETED_OID: &str = "1.2.840.113556.1.4.417";

    /// A ModifyRequest for a DN that does not exist, with the given [0] controls.
    fn modify_frame(ctrl: &[u8]) -> Vec<u8> {
        let inner = [
            tlv(0x04, format!("uid=nobody,{SUFFIX}").as_bytes()),
            tlv(0x30, &[]),
        ]
        .concat();
        let mut body = tlv(0x02, &[9]);
        body.extend(tlv(0x66, &inner));
        if !ctrl.is_empty() {
            body.extend(tlv(0xa0, ctrl));
        }
        tlv(0x30, &body)
    }

    /// `process` on `wire`, decoded by the codec as a client sends it, as the admin.
    async fn run(wire: &[u8]) -> (&'static str, Vec<LdapMsg>, After) {
        let req = Codec::default()
            .decode(&mut BytesMut::from(wire))
            .ok()
            .flatten()
            .expect("the codec reads the frame");
        let mut a = Principal::Admin(ADMIN.into());
        process(
            &directory(),
            &mut a,
            Client::default(),
            Transport::Plain,
            &Options::default(),
            None,
            req,
        )
        .await
    }

    /// The messages `process` answers `wire` with.
    async fn reply(wire: &[u8]) -> Vec<LdapMsg> {
        run(wire).await.1
    }

    /// A request frame: msgid 9, the protocolOp `op`, and the [0] controls if any.
    fn op_frame(op: &[u8], ctrl: &[u8]) -> Vec<u8> {
        let mut body = tlv(0x02, &[9]);
        body.extend(op);
        if !ctrl.is_empty() {
            body.extend(tlv(0xa0, ctrl));
        }
        tlv(0x30, &body)
    }

    fn add_op() -> Vec<u8> {
        let dn = format!("uid=nobody,{SUFFIX}");
        tlv(0x68, &[tlv(0x04, dn.as_bytes()), tlv(0x30, &[])].concat())
    }

    fn delete_op() -> Vec<u8> {
        tlv(0x4a, format!("uid=nobody,{SUFFIX}").as_bytes())
    }

    fn moddn_op() -> Vec<u8> {
        let dn = format!("uid=nobody,{SUFFIX}");
        let body = [
            tlv(0x04, dn.as_bytes()),
            tlv(0x04, b"uid=other"),
            tlv(0x01, &[0xff]),
        ]
        .concat();
        tlv(0x6c, &body)
    }

    fn compare_op() -> Vec<u8> {
        let dn = format!("uid=nobody,{SUFFIX}");
        let ava = [tlv(0x04, b"uid"), tlv(0x04, b"nobody")].concat();
        tlv(0x6e, &[tlv(0x04, dn.as_bytes()), tlv(0x30, &ava)].concat())
    }

    /// WhoAmI, an extended operation.
    fn extended_op() -> Vec<u8> {
        tlv(0x77, &tlv(0x80, b"1.3.6.1.4.1.4203.1.11.3"))
    }

    /// A SearchRequest body with the given tags and sizeLimit/timeLimit contents, and no controls.
    fn search_wire(
        base: u8,
        scope: u8,
        deref: u8,
        size_tag: u8,
        size: &[u8],
        time: &[u8],
    ) -> Vec<u8> {
        let mut s = tlv(base, SUFFIX.as_bytes());
        s.extend(tlv(scope, &[2]));
        s.extend(tlv(deref, &[0]));
        s.extend(tlv(size_tag, size));
        s.extend(tlv(0x02, time));
        s.extend(tlv(0x01, &[0])); // typesOnly
        s.extend(tlv(0x87, b"objectClass")); // filter: present
        s.extend(tlv(0x30, &[])); // attributes
        let mut body = tlv(0x02, &[9]);
        body.extend(tlv(0x63, &s));
        tlv(0x30, &body)
    }

    /// A simple bind as `dn` with `pw`, carrying `ctrl`.
    fn bind_msg(ctrl: Vec<LdapControl>, pw: &str) -> LdapMsg {
        LdapMsg {
            msgid: 3,
            op: LdapOp::BindRequest(LdapBindRequest {
                version: 3,
                dn: format!("uid=nobody,{SUFFIX}"),
                cred: LdapBindCred::Simple(pw.into()),
            }),
            ctrl,
        }
    }

    fn code_of(m: &LdapMsg) -> &LdapResultCode {
        match &m.op {
            LdapOp::SearchResultDone(r)
            | LdapOp::ModifyResponse(r)
            | LdapOp::AddResponse(r)
            | LdapOp::DelResponse(r)
            | LdapOp::ModifyDNResponse(r)
            | LdapOp::CompareResult(r) => &r.code,
            LdapOp::BindResponse(r) => &r.res.code,
            LdapOp::ExtendedResponse(r) => &r.res.code,
            _ => panic!("expected a result message"),
        }
    }

    #[tokio::test]
    async fn a_critical_control_a_search_does_not_read_is_refused() {
        let refused = Some(LdapResultCode::UnavailableCriticalExtension);
        // Critical DirSync: known to ldap3, not implemented here.
        let dirsync = control_el(DIRSYNC_OID, true, Some(&dirsync_value()));
        assert_eq!(serve(&search_frame(&dirsync)).await, refused);
        // Critical ShowDeleted: not read by search.
        let show = control_el(SHOW_DELETED_OID, true, None);
        assert_eq!(serve(&search_frame(&show)).await, refused);
        // Critical password policy request: accepted on every operation, so served.
        let ppolicy = control_el(PPOLICY_OID, true, None);
        assert_eq!(
            serve(&search_frame(&ppolicy)).await,
            Some(LdapResultCode::Success)
        );
        // The same controls non-critical are ignored, and the search is served.
        let ok = [
            control_el(DIRSYNC_OID, false, Some(&dirsync_value())),
            control_el(SHOW_DELETED_OID, false, None),
            control_el(PPOLICY_OID, false, None),
        ]
        .concat();
        assert_eq!(
            serve(&search_frame(&ok)).await,
            Some(LdapResultCode::Success)
        );
        // A critical ManageDsaIT is read by search, so it is served.
        let manage = control_el(MANAGE_DSA_IT_OID, true, None);
        assert_eq!(
            serve(&search_frame(&manage)).await,
            Some(LdapResultCode::Success)
        );
        // Criticality that is not one octet is not read: the frame is refused.
        let mut bad = tlv(0x04, SHOW_DELETED_OID.as_bytes());
        bad.extend(tlv(0x01, &[0xff, 0xff]));
        assert!(decodes_not(&search_frame(&tlv(0x30, &bad))));
    }

    #[tokio::test]
    async fn a_critical_control_a_modify_does_not_read_is_refused() {
        // Baseline: the same modify with no control.
        let baseline = code_of(&reply(&modify_frame(&[])).await[0]).clone();
        assert_ne!(baseline, LdapResultCode::UnavailableCriticalExtension);
        let paged = control_el(PAGED_OID, true, Some(&paged_value(&[2])));
        let as_of = control_el(AS_OF_CONTROL_OID, true, Some(b"7"));
        let show = control_el(SHOW_DELETED_OID, true, None);
        for ctrl in [paged, as_of, show] {
            let got = reply(&modify_frame(&ctrl)).await;
            assert_eq!(
                code_of(&got[0]),
                &LdapResultCode::UnavailableCriticalExtension
            );
        }
        // Non-critical: ignored, same answer as the baseline.
        let ignored = control_el(SHOW_DELETED_OID, false, None);
        assert_eq!(code_of(&reply(&modify_frame(&ignored)).await[0]), &baseline);
    }

    #[tokio::test]
    async fn a_critical_control_a_bind_does_not_read_is_refused() {
        let bind = |ctrl: Vec<LdapControl>| LdapMsg {
            msgid: 3,
            op: LdapOp::BindRequest(LdapBindRequest {
                version: 3,
                dn: String::new(),
                cred: LdapBindCred::Simple(String::new()),
            }),
            ctrl,
        };
        let run = |req: LdapMsg| async move {
            let mut who = Principal::Anonymous;
            process(
                &directory(),
                &mut who,
                Client::default(),
                Transport::Plain,
                &Options::default(),
                None,
                req,
            )
            .await
            .1
        };
        let baseline = run(bind(vec![])).await;
        let unknown = LdapControl::Unknown {
            oid: "1.2.3.4".into(),
            criticality: true,
            value: None,
        };
        let refused = run(bind(vec![unknown])).await;
        assert_eq!(
            code_of(&refused[0]),
            &LdapResultCode::UnavailableCriticalExtension
        );
        let ignored = run(bind(vec![LdapControl::Unknown {
            oid: "1.2.3.4".into(),
            criticality: false,
            value: None,
        }]))
        .await;
        assert_eq!(code_of(&ignored[0]), code_of(&baseline[0]));
    }

    #[tokio::test]
    async fn negative_search_limits_are_protocol_errors_read_signed() {
        for (size, time, want) in [
            (&[0xff][..], &[0][..], LdapResultCode::ProtocolError), // sizeLimit -1
            (&[0][..], &[0xff][..], LdapResultCode::ProtocolError), // timeLimit -1
            (&[0, 0xff][..], &[0][..], LdapResultCode::Success),    // sizeLimit 255
            (&[0][..], &[0, 0xff][..], LdapResultCode::Success),    // timeLimit 255
        ] {
            let wire = tlv(0x30, &search_body_limits(&[], size, time));
            assert_eq!(
                serve(&wire).await,
                Some(want),
                "limits {size:02x?} {time:02x?}"
            );
        }
        // The hand reader gives the signed values, which the codec copies onto the request.
        let wire = tlv(0x30, &search_body_limits(&[], &[0xff], &[0xfe]));
        assert_eq!(raw_frame(&wire).unwrap().limits, Some((-1, -2)));
        let req = Codec::default()
            .decode(&mut BytesMut::from(&wire[..]))
            .ok()
            .flatten()
            .unwrap();
        let LdapOp::SearchRequest(s) = req.op else {
            panic!("a search");
        };
        assert_eq!((s.sizelimit, s.timelimit), (-1, -2));
    }

    #[tokio::test]
    async fn two_frames_in_one_buffer_decode_in_order() {
        let mut buf = BytesMut::new();
        buf.extend(search_frame(&paged_control(&paged_value(&[0xff]), false)));
        buf.extend(search_frame(&[]));
        let mut codec = Codec::default();
        let first = codec.decode(&mut buf).unwrap().unwrap();
        assert!(matches!(
            first.ctrl.as_slice(),
            [LdapControl::SimplePagedResults { size: -1, .. }]
        ));
        let second = codec.decode(&mut buf).unwrap().unwrap();
        assert!(second.ctrl.is_empty());
        assert!(codec.decode(&mut buf).unwrap().is_none());
    }

    #[tokio::test]
    async fn critical_manage_dsa_it_and_password_policy_are_no_ops_on_modify() {
        let baseline = code_of(&reply(&modify_frame(&[])).await[0]).clone();
        for ctrl in [
            control_el(MANAGE_DSA_IT_OID, true, None),
            control_el(PPOLICY_OID, true, None),
        ] {
            assert_eq!(code_of(&reply(&modify_frame(&ctrl)).await[0]), &baseline);
        }
    }

    #[tokio::test]
    async fn critical_dirsync_is_refused_on_every_other_operation() {
        let dirsync = control_el(DIRSYNC_OID, true, Some(&dirsync_value()));
        for op in [
            add_op(),
            delete_op(),
            moddn_op(),
            compare_op(),
            extended_op(),
        ] {
            let got = reply(&op_frame(&op, &dirsync)).await;
            assert_eq!(
                code_of(&got[0]),
                &LdapResultCode::UnavailableCriticalExtension
            );
        }
    }

    #[tokio::test]
    async fn abandon_and_unbind_with_a_critical_control_keep_their_behaviour() {
        let dirsync = control_el(DIRSYNC_OID, true, Some(&dirsync_value()));
        // Abandon has no response; it is not refused and the connection stays open.
        let (_, out, after) = run(&op_frame(&tlv(0x50, &[9]), &dirsync)).await;
        assert!(out.is_empty());
        assert!(matches!(after, After::Continue));
        // Unbind has no response and still closes the connection.
        let (_, out, after) = run(&op_frame(&tlv(0x42, &[]), &dirsync)).await;
        assert!(out.is_empty());
        assert!(matches!(after, After::Close));
    }

    #[tokio::test]
    async fn a_failed_bind_leaves_the_connection_anonymous() {
        // Refused: a critical control the bind does not read.
        let mut who = Principal::User(format!("uid=nobody,{SUFFIX}"));
        let unknown = LdapControl::Unknown {
            oid: "1.2.3.4".into(),
            criticality: true,
            value: None,
        };
        process(
            &directory(),
            &mut who,
            Client::default(),
            Transport::Plain,
            &Options::default(),
            None,
            bind_msg(vec![unknown], "pw"),
        )
        .await;
        assert!(matches!(who, Principal::Anonymous));
        // Refused: a password without TLS when TLS is required.
        let mut who = Principal::User(format!("uid=nobody,{SUFFIX}"));
        let opts = Options {
            require_tls_for_bind: true,
            ..Options::default()
        };
        process(
            &directory(),
            &mut who,
            Client::default(),
            Transport::Plain,
            &opts,
            None,
            bind_msg(vec![], "pw"),
        )
        .await;
        assert!(matches!(who, Principal::Anonymous));
    }

    #[tokio::test]
    async fn a_successful_bind_ends_as_the_new_principal() {
        // The bind arm resets the connection to anonymous first; a good bind must still land.
        let mut who = Principal::User(format!("uid=nobody,{SUFFIX}"));
        let mut req = bind_msg(vec![], ADMIN_PW);
        if let LdapOp::BindRequest(b) = &mut req.op {
            b.dn = ADMIN.into();
        }
        let out = process(
            &directory(),
            &mut who,
            Client::default(),
            Transport::Plain,
            &Options::default(),
            None,
            req,
        )
        .await
        .1;
        assert_eq!(code_of(&out[0]), &LdapResultCode::Success);
        assert!(
            !matches!(who, Principal::Anonymous | Principal::User(_)),
            "{who:?}"
        );
    }

    #[test]
    fn a_length_that_overflows_is_refused() {
        // Long-form length 2^64-1: the body end would wrap if it were added unchecked.
        let wire = [
            0x30, 0x0d, 0x02, 0x01, 0x01, 0x42, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff,
        ];
        assert!(raw_frame(&wire).is_none());
        assert!(decodes_not(&wire));
    }

    #[test]
    fn unreadable_search_limits_are_refused() {
        let frame = |base, scope, deref, size_tag, size: &[u8]| {
            search_wire(base, scope, deref, size_tag, size, &[0])
        };
        // Each of these is not read exactly: the hand reader refuses it, and so does the codec.
        for (name, wire) in [
            ("empty sizeLimit", frame(0x04, 0x0a, 0x0a, 0x02, &[])),
            ("9-byte sizeLimit", frame(0x04, 0x0a, 0x0a, 0x02, &[0; 9])),
            (
                "sizeLimit with a wrong tag",
                frame(0x04, 0x0a, 0x0a, 0x0a, &[0]),
            ),
            (
                "baseObject with a wrong tag",
                frame(0x0a, 0x0a, 0x0a, 0x02, &[0]),
            ),
            (
                "scope with a wrong tag",
                frame(0x04, 0x02, 0x0a, 0x02, &[0]),
            ),
            (
                "derefAliases with a wrong tag",
                frame(0x04, 0x0a, 0x02, 0x02, &[0]),
            ),
        ] {
            assert!(raw_frame(&wire).is_none(), "hand reader: {name}");
            assert!(decodes_not(&wire), "codec: {name}");
        }
        // Outside the 32-bit range: read exactly as signed (2^31), then the codec refuses it.
        let big = frame(0x04, 0x0a, 0x0a, 0x02, &[0x00, 0x80, 0, 0, 0]);
        assert_eq!(raw_frame(&big).unwrap().limits, Some((1i64 << 31, 0)));
        assert!(decodes_not(&big), "outside 32-bit range");
    }

    #[tokio::test]
    async fn a_page_for_an_unapplied_snapshot_gets_busy() {
        let d = directory();
        let a = Principal::Admin(ADMIN.into());
        let s = all_people_search();
        let opts = Options::default();
        // A cookie that pins a snapshot this member never reaches.
        let ctl = search_controls(&[LdapControl::SimplePagedResults {
            size: 2,
            cookie: vec![],
        }])
        .ok()
        .unwrap();
        let pin = paging::Pin {
            seq: 1_000_000,
            issued: unix_now(),
            as_of: paging::as_of_digest(None),
            ctx: request_context(&s, ctl.manage_dsa_it, &a),
            after: b"uid=zz,ou=people,dc=x".to_vec(),
        };
        let cookie = opts.paging.seal(&pin).unwrap();
        // Waits the full lag wait, then busy (51).
        let started = std::time::Instant::now();
        let err = page(&d, &a, &s, 2, cookie.clone(), &opts)
            .await
            .err()
            .unwrap();
        assert_eq!(err.code, LdapResultCode::Busy);
        assert!(started.elapsed() >= paging::LAG_WAIT);
        // With every waiter slot taken, busy comes at once.
        opts.paging
            .waiters_for_test()
            .store(paging::MAX_LAG_WAITERS, std::sync::atomic::Ordering::SeqCst);
        let started = std::time::Instant::now();
        let err = page(&d, &a, &s, 2, cookie, &opts).await.err().unwrap();
        assert_eq!(err.code, LdapResultCode::Busy);
        assert!(started.elapsed() < std::time::Duration::from_millis(500));
    }

    #[tokio::test]
    async fn a_group_removal_takes_effect_on_the_next_page() {
        const HD: &str = "uid=hd,ou=people,dc=x";
        const GROUP: &str = "cn=helpdesk,ou=groups,dc=x";
        let d = Directory::new(
            Arc::new(MemStore::default()),
            vec![],
            SUFFIX,
            ADMIN,
            ADMIN_PW,
        )
        .unwrap()
        // Only group members may read (built-in user rules off), so membership decides the view.
        .with_acl(
            vec![
                talaan_core::domain::acl::Rule::new(
                    SUFFIX,
                    &format!("group:{GROUP}"),
                    &["read"],
                    None,
                )
                .unwrap(),
            ],
            false,
        );
        d.bootstrap(&[SUFFIX.into()]).unwrap();
        let d = Arc::new(d);
        let a = Principal::Admin(ADMIN.into());
        d.add(&a, person("hd")).unwrap();
        d.add(&a, person("ann")).unwrap();
        d.add(
            &a,
            Entry::new(GROUP)
                .with("objectClass", &["groupOfNames"])
                .with("cn", &["helpdesk"])
                .with("member", &[HD]),
        )
        .unwrap();
        let hd = Principal::User(HD.into());
        let s = all_people_search();
        let opts = Options::default();
        let (first, cookie, code) = page(&d, &hd, &s, 1, vec![], &opts).await.unwrap();
        assert_eq!((first.len(), code), (1, LdapResultCode::Success));
        assert!(!cookie.is_empty());
        // Membership ends between pages: the next page sees nothing the group no longer grants.
        d.delete(&a, GROUP).unwrap();
        let (rest, _, _) = page(&d, &hd, &s, 1, cookie, &opts).await.unwrap();
        assert!(rest.is_empty(), "a revoked member still reads: {rest:?}");
    }

    #[tokio::test]
    async fn paging_with_a_time_as_of_pins_the_resolved_snapshot() {
        let d = directory();
        let a = Principal::Admin(ADMIN.into());
        let s = all_people_search();
        let opts = Options::default();
        let future = Some("2100-01-01T00:00:00Z");
        let (first, mut cookie, _) = page_asof(&d, &a, &s, 2, vec![], future, &opts)
            .await
            .unwrap();
        d.add(&a, person("late")).unwrap();
        let mut seen = first;
        while !cookie.is_empty() {
            let (dns, next, _) = page_asof(&d, &a, &s, 2, cookie, future, &opts)
                .await
                .unwrap();
            seen.extend(dns);
            cookie = next;
        }
        assert!(!seen.iter().any(|dn| dn.contains("late")));
        let mut unique = seen.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), seen.len());
    }

    #[tokio::test]
    async fn the_as_of_control_must_match_on_every_page_both_ways() {
        let d = directory();
        let a = Principal::Admin(ADMIN.into());
        let s = all_people_search();
        let opts = Options::default();
        // Started with an as-of control, continued without one.
        let (_, cookie, _) = page_asof(&d, &a, &s, 1, vec![], Some("2100-01-01T00:00:00Z"), &opts)
            .await
            .unwrap();
        assert_eq!(
            page_asof(&d, &a, &s, 1, cookie, None, &opts)
                .await
                .err()
                .unwrap()
                .code,
            LdapResultCode::ProtocolError
        );
        // Started without, continued with one.
        let (_, cookie, _) = page_asof(&d, &a, &s, 1, vec![], None, &opts).await.unwrap();
        assert_eq!(
            page_asof(&d, &a, &s, 1, cookie, Some("2100-01-01T00:00:00Z"), &opts)
                .await
                .err()
                .unwrap()
                .code,
            LdapResultCode::ProtocolError
        );
    }

    #[tokio::test]
    async fn a_dn_of_a_thousand_bytes_pages() {
        let d = directory();
        let a = Principal::Admin(ADMIN.into());
        let s = all_people_search();
        let opts = Options::default();
        for n in 0..3 {
            d.add(&a, person(&format!("{n}{}", "a".repeat(1000))))
                .unwrap();
        }
        let mut cookie = vec![];
        let mut seen = vec![];
        loop {
            let (dns, next, code) = page(&d, &a, &s, 1, cookie, &opts).await.unwrap();
            assert_eq!(code, LdapResultCode::Success);
            seen.extend(dns);
            cookie = next;
            if cookie.is_empty() {
                break;
            }
        }
        assert_eq!(seen.iter().filter(|dn| dn.len() > 1000).count(), 3);
        let mut unique = seen.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), seen.len());
    }

    async fn bind(d: &Arc<Directory>, dn: &str, pw: &str, ppolicy: bool) -> LdapMsg {
        bind_with(d, dn, LdapBindCred::Simple(pw.into()), false, None, ppolicy).await
    }

    /// A bind with any credential; `tls` marks the connection encrypted, `cert` is the login a
    /// client certificate maps to (for SASL EXTERNAL).
    async fn bind_with(
        d: &Arc<Directory>,
        dn: &str,
        cred: LdapBindCred,
        tls: bool,
        cert: Option<&str>,
        ppolicy: bool,
    ) -> LdapMsg {
        let ctrl = if ppolicy {
            vec![LdapControl::PasswordPolicyRequest { criticality: false }]
        } else {
            vec![]
        };
        let req = LdapMsg {
            msgid: 7,
            op: LdapOp::BindRequest(LdapBindRequest {
                version: 3,
                dn: dn.into(),
                cred,
            }),
            ctrl,
        };
        let mut who = Principal::Anonymous;
        let c = Client {
            tls,
            ..Client::default()
        };
        let (_, mut out, _) = process(
            d,
            &mut who,
            c,
            Transport::Plain,
            &Options::default(),
            cert,
            req,
        )
        .await;
        out.remove(0)
    }

    fn bind_result(m: &LdapMsg) -> LdapResultCode {
        match &m.op {
            LdapOp::BindResponse(r) => r.res.code.clone(),
            other => panic!("not a bind response: {other:?}"),
        }
    }

    /// The control's value, when the response carries the Password Policy control.
    fn ppolicy_value(m: &LdapMsg) -> Option<Option<Vec<u8>>> {
        m.ctrl.iter().find_map(|c| match c {
            LdapControl::Unknown { oid, value, .. } if oid == PPOLICY_OID => Some(value.clone()),
            _ => None,
        })
    }

    fn wire(m: LdapMsg) -> Vec<u8> {
        let mut buf = BytesMut::new();
        LdapCodec::default().encode(m, &mut buf).unwrap();
        buf.to_vec()
    }

    #[test]
    fn response_control_bytes() {
        // Message 1, BindResponse success with empty strings, then the control. The OID is the
        // ASCII "1.3.6.1.4.1.42.2.27.8.5.1" (25 bytes):
        //   controlValue, changeAfterReset: 30 03 81 01 02 (SEQUENCE, error [1] = 2)
        //   control: 30 22 | 04 19 <oid> | 04 05 <value>  (criticality omitted: DEFAULT FALSE)
        //   controls: a0 24 <control>
        //   message: 30 32 | 02 01 01 | 61 07 0a 01 00 04 00 04 00 | <controls>
        let oid = b"1.3.6.1.4.1.42.2.27.8.5.1";
        let mut want = vec![0x30, 0x32, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00];
        want.extend([0x04, 0x00, 0x04, 0x00, 0xa0, 0x24, 0x30, 0x22, 0x04, 0x19]);
        want.extend(oid);
        want.extend([0x04, 0x05, 0x30, 0x03, 0x81, 0x01, 0x02]);
        let msg = |ctrl| LdapMsg {
            msgid: 1,
            op: LdapOp::BindResponse(LdapBindResponse {
                res: result(LdapResultCode::Success, ""),
                saslcreds: None,
            }),
            ctrl: vec![ctrl],
        };
        assert_eq!(wire(msg(ppolicy_control(true))), want);

        // Normal user: an empty SEQUENCE, so the control is 30 1f | 04 19 <oid> | 04 02 30 00.
        let mut normal = vec![0x30, 0x2f, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00];
        normal.extend([0x04, 0x00, 0x04, 0x00, 0xa0, 0x21, 0x30, 0x1f, 0x04, 0x19]);
        normal.extend(oid);
        normal.extend([0x04, 0x02, 0x30, 0x00]);
        assert_eq!(wire(msg(ppolicy_control(false))), normal);

        // No control at all: the response is unchanged from before this feature.
        let bare = LdapMsg {
            ctrl: vec![],
            ..msg(ppolicy_control(false))
        };
        assert_eq!(
            wire(bare),
            vec![
                0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00
            ]
        );
    }

    #[tokio::test]
    async fn pwdreset_user_with_control_is_told_to_change() {
        let d = directory();
        let m = bind(&d, BOB, "bob-reset-pass-1", true).await;
        assert_eq!(bind_result(&m), LdapResultCode::Success);
        assert_eq!(
            ppolicy_value(&m),
            Some(Some(vec![0x30, 0x03, 0x81, 0x01, 0x02]))
        );
    }

    #[tokio::test]
    async fn pwdreset_user_without_control_gets_no_control() {
        let d = directory();
        let m = bind(&d, BOB, "bob-reset-pass-1", false).await;
        assert_eq!(bind_result(&m), LdapResultCode::Success);
        assert_eq!(ppolicy_value(&m), None);
    }

    #[tokio::test]
    async fn normal_user_with_control_gets_empty_value() {
        let d = directory();
        let m = bind(&d, ANN, "ann-password", true).await;
        assert_eq!(bind_result(&m), LdapResultCode::Success);
        assert_eq!(ppolicy_value(&m), Some(Some(vec![0x30, 0x00])));
    }

    #[tokio::test]
    async fn wrong_password_reveals_nothing_about_must_change() {
        let d = directory();
        // Bob (must change) and Ann (normal) fail the same way: 49, and no control either way.
        let bob = bind(&d, BOB, "not-the-password", true).await;
        let ann = bind(&d, ANN, "not-the-password", true).await;
        let nobody = bind(&d, "uid=nobody,ou=people,dc=x", "not-the-password", true).await;
        assert_eq!(bind_result(&bob), LdapResultCode::InvalidCredentials);
        assert_eq!(bind_result(&ann), LdapResultCode::InvalidCredentials);
        assert_eq!(bind_result(&nobody), LdapResultCode::InvalidCredentials);
        assert_eq!(ppolicy_value(&bob), None);
        assert_eq!(ppolicy_value(&ann), None);
        assert_eq!(ppolicy_value(&nobody), None);
        let bob = wire(bob);
        assert_eq!(bob, wire(ann));
        assert_eq!(bob, wire(nobody));
    }

    fn plain(login: &str, pw: &str) -> LdapBindCred {
        LdapBindCred::SASL(SaslCredentials {
            mechanism: "PLAIN".into(),
            credentials: format!("\0{login}\0{pw}").into_bytes(),
        })
    }

    #[tokio::test]
    async fn sasl_binds_get_the_control_too() {
        let d = directory();
        // PLAIN (over TLS): Bob is told to change, a wrong password gets no control.
        let ok = bind_with(&d, "", plain("bob", "bob-reset-pass-1"), true, None, true).await;
        assert_eq!(bind_result(&ok), LdapResultCode::Success);
        assert_eq!(
            ppolicy_value(&ok),
            Some(Some(vec![0x30, 0x03, 0x81, 0x01, 0x02]))
        );
        let bad = bind_with(&d, "", plain("bob", "not-the-password"), true, None, true).await;
        assert_eq!(bind_result(&bad), LdapResultCode::InvalidCredentials);
        assert_eq!(ppolicy_value(&bad), None);
        // EXTERNAL: a certificate for Bob gets the same answer; for Ann, the empty value.
        let ext = || {
            LdapBindCred::SASL(SaslCredentials {
                mechanism: "EXTERNAL".into(),
                credentials: vec![],
            })
        };
        let bob = bind_with(&d, "", ext(), true, Some("bob"), true).await;
        assert_eq!(bind_result(&bob), LdapResultCode::Success);
        assert_eq!(
            ppolicy_value(&bob),
            Some(Some(vec![0x30, 0x03, 0x81, 0x01, 0x02]))
        );
        let ann = bind_with(&d, "", ext(), true, Some("ann"), true).await;
        assert_eq!(bind_result(&ann), LdapResultCode::Success);
        assert_eq!(ppolicy_value(&ann), Some(Some(vec![0x30, 0x00])));
    }
}
