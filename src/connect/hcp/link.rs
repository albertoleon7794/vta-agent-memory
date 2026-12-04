//! The HCP connect link: what the `hcp` CLI shows as a QR code so the person's wallet binds its approval to this
//! agent and this grant request (v2 plan §3.4 "The link"; the Keyring wallet's
//! `connected-agents/hcp/connectLink.ts`).
//!
//! `https://link.trustoverip.org/t#_from=<vid>&_id=<uuid>&_type=/vti/flow/hcp-connect/0.1`
//!
//! - Exactly those three members, in the fragment. No VTA DID (with one the link can pass the limit) and no expiry
//!   (the held request's own `expiresAt` bounds a late scan).
//! - At most [`MAX_LINK_BYTES`] UTF-8 bytes, the same limit as the pairing link (VTI-LNK-081).
//! - `_from` is the agent's VID, written through [`pairing::encode_from`], so a DID with `&`, `=`, `#` or `%` in it
//!   (a `did:webvh` with a port, from phase P2) still reads back as itself.
//! - `_id` is the grant request's `threadId` without its `urn:uuid:` prefix: a lower-case v4 UUID.
//!
//! [`read_hcp_connect_link`] is a port of Keyring's reader, rule for rule: a link it refuses is one the phone refuses.
//! [`hcp_connect_link`] never writes a link the reader would refuse: it reads its own output back before returning
//! it. The reader still accepts only an Ed25519 `did:key` as `_from` (Brendan's B2: `did:key` is the agent identity in
//! phases P0 and P1); when Keyring's reader takes `did:webvh`, this port changes with it.

use super::super::pairing::{LINK_HOST, MAX_LINK_BYTES, encode_from};

/// The flow type the link names, in the relative form the writer uses.
pub const HCP_CONNECT_TYPE: &str = "/vti/flow/hcp-connect/0.1";
/// The absolute form of the same flow type, which the reader also accepts.
pub const HCP_CONNECT_TYPE_ABSOLUTE: &str = "https://link.trustoverip.org/vti/flow/hcp-connect/0.1";

const MEMBERS: [&str; 3] = ["_from", "_id", "_type"];

/// The member that says where a link came from, and the one value it takes: `_c=site`, the example the plan's W3 gives
/// (agent-connect plan companion 2026-12-03-bam-2, section 1.4). Written only for a link a website asked for; a link
/// without it is a terminal agent's. Keyring's reader takes exactly `_from`, `_id` and `_type` until it learns this
/// member, so a phone that has not refuses a site link: use it only with a Keyring that reads it.
pub const ORIGIN_MEMBER: &str = "_c";
pub const ORIGIN_SITE: &str = "site";

/// Where a connect link is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LinkOrigin {
    /// A person's own terminal: the three members, as always.
    #[default]
    Terminal,
    /// A website: the same three members and `_c=site`, for the phone to show website wording.
    Site,
}

/// A connect link's parts, as the reader returns them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HcpConnectLink {
    pub client_vid: String,
    pub uuid: String,
    /// `urn:uuid:<uuid>`: the grant request's thread.
    pub thread_id: String,
}

/// Why a connect link could not be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HcpLinkError {
    /// The VID is not one the phone's reader accepts (today, an Ed25519 `did:key`).
    VidNotAccepted(String),
    /// The thread is not `urn:uuid:` and a lower-case v4 UUID.
    BadThread(String),
    /// Over [`MAX_LINK_BYTES`].
    TooLong(usize),
}

impl std::fmt::Display for HcpLinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HcpLinkError::VidNotAccepted(v) => {
                write!(f, "the phone's reader does not accept the agent's VID {v}")
            }
            HcpLinkError::BadThread(t) => {
                write!(f, "the threadId {t} is not urn:uuid:<lower-case v4 UUID>")
            }
            HcpLinkError::TooLong(n) => write!(
                f,
                "the connect link would be {n} bytes, over the {MAX_LINK_BYTES} a QR code holds"
            ),
        }
    }
}

impl std::error::Error for HcpLinkError {}

fn prefix() -> String {
    format!("https://{LINK_HOST}/t#")
}

/// An Ed25519 `did:key`: `did:key:z6Mk` and 44 base58btc characters (Keyring's `CLIENT_VID`).
pub fn is_ed25519_did_key(vid: &str) -> bool {
    const BASE58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    vid.strip_prefix("did:key:z6Mk")
        .is_some_and(|rest| rest.len() == 44 && rest.chars().all(|c| BASE58.contains(c)))
}

/// A lower-case v4 UUID (Keyring's `UUID`).
pub fn is_lower_v4_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    let hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
    b.iter().enumerate().all(|(i, &c)| match i {
        8 | 13 | 18 | 23 => c == b'-',
        14 => c == b'4',
        19 => matches!(c, b'8' | b'9' | b'a' | b'b'),
        _ => hex(c),
    })
}

/// `decodeURIComponent`: `%XX` sequences decoded, the result UTF-8. `None` where the JavaScript function throws (a
/// malformed escape, or bytes that are not UTF-8).
fn decode_uri_component(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            // Both must be hex digits: `u8::from_str_radix` alone takes a sign (`%+1`), which JavaScript refuses.
            let digits = bytes.get(i + 1..i + 3)?;
            if !digits.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let text = std::str::from_utf8(digits).ok()?;
            out.push(u8::from_str_radix(text, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The link's parts, or `None` when `text` is not exactly an HCP connect link: Keyring's `readHcpConnectLink`.
pub fn read_hcp_connect_link(text: &str) -> Option<HcpConnectLink> {
    read_members(text, false).map(|(link, _)| link)
}

/// [`read_hcp_connect_link`], also taking the origin member (`allow_origin`), with the origin it names.
fn read_members(text: &str, allow_origin: bool) -> Option<(HcpConnectLink, LinkOrigin)> {
    if text.len() > MAX_LINK_BYTES {
        return None;
    }
    let fragment = text.strip_prefix(prefix().as_str())?;
    let mut values: [Option<String>; 3] = [None, None, None];
    let mut origin: Option<LinkOrigin> = None;
    for part in fragment.split('&') {
        let (name, value) = part.split_once('=')?;
        if allow_origin && name == ORIGIN_MEMBER {
            if origin.is_some() || value != ORIGIN_SITE {
                return None;
            }
            origin = Some(LinkOrigin::Site);
            continue;
        }
        let at = MEMBERS.iter().position(|m| *m == name)?;
        if values[at].is_some() {
            return None;
        }
        values[at] = Some(decode_uri_component(value)?);
    }
    let [Some(client_vid), Some(uuid), Some(type_)] = values else {
        return None;
    };
    if !is_ed25519_did_key(&client_vid) || !is_lower_v4_uuid(&uuid) {
        return None;
    }
    if type_ != HCP_CONNECT_TYPE && type_ != HCP_CONNECT_TYPE_ABSOLUTE {
        return None;
    }
    Some((
        HcpConnectLink {
            thread_id: format!("urn:uuid:{uuid}"),
            client_vid,
            uuid,
        },
        origin.unwrap_or_default(),
    ))
}

/// The connect link for the grant request on `thread_id` from `client_vid`. Refused when the reader would refuse it,
/// so it never writes a link the phone cannot read back.
pub fn hcp_connect_link(client_vid: &str, thread_id: &str) -> Result<String, HcpLinkError> {
    hcp_connect_link_for(client_vid, thread_id, LinkOrigin::Terminal)
}

/// [`hcp_connect_link`] for `origin`: a [`LinkOrigin::Site`] link carries `_c=site` after the three members.
pub fn hcp_connect_link_for(
    client_vid: &str,
    thread_id: &str,
    origin: LinkOrigin,
) -> Result<String, HcpLinkError> {
    let uuid = thread_id
        .strip_prefix("urn:uuid:")
        .filter(|u| is_lower_v4_uuid(u))
        .ok_or_else(|| HcpLinkError::BadThread(thread_id.to_string()))?;
    let mut link = format!(
        "{}_from={}&_id={uuid}&_type={HCP_CONNECT_TYPE}",
        prefix(),
        encode_from(client_vid)
    );
    if origin == LinkOrigin::Site {
        link.push_str(&format!("&{ORIGIN_MEMBER}={ORIGIN_SITE}"));
    }
    if link.len() > MAX_LINK_BYTES {
        return Err(HcpLinkError::TooLong(link.len()));
    }
    match read_members(&link, true) {
        Some((read, got))
            if read.client_vid == client_vid && read.thread_id == thread_id && got == origin =>
        {
            Ok(link)
        }
        _ => Err(HcpLinkError::VidNotAccepted(client_vid.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VID: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    const UUID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";

    fn link() -> String {
        format!(
            "https://link.trustoverip.org/t#_from={VID}&_id={UUID}&_type=/vti/flow/hcp-connect/0.1"
        )
    }

    #[test]
    fn the_written_link_reads_back_with_its_parts() {
        let written = hcp_connect_link(VID, &format!("urn:uuid:{UUID}")).unwrap();
        assert_eq!(written, link());
        let read = read_hcp_connect_link(&written).unwrap();
        assert_eq!(read.client_vid, VID);
        assert_eq!(read.uuid, UUID);
        assert_eq!(read.thread_id, format!("urn:uuid:{UUID}"));
    }

    #[test]
    fn a_site_link_adds_the_marker_and_a_terminal_link_never_has_it() {
        let thread = format!("urn:uuid:{UUID}");
        let site = hcp_connect_link_for(VID, &thread, LinkOrigin::Site).unwrap();
        assert_eq!(site, format!("{}&_c=site", link()));
        assert!(site.len() <= MAX_LINK_BYTES);
        let terminal = hcp_connect_link_for(VID, &thread, LinkOrigin::Terminal).unwrap();
        assert_eq!(terminal, link());
        assert!(!hcp_connect_link(VID, &thread).unwrap().contains("_c="));
        // The strict reader (Keyring's, rule for rule) still takes exactly three members.
        assert!(read_hcp_connect_link(&site).is_none());
        assert!(read_hcp_connect_link(&terminal).is_some());
        // The marker reads back, and only as `site`, once.
        let (read, origin) = read_members(&site, true).unwrap();
        assert_eq!((read.uuid.as_str(), origin), (UUID, LinkOrigin::Site));
        assert!(read_members(&format!("{}&_c=other", link()), true).is_none());
        assert!(read_members(&format!("{site}&_c=site"), true).is_none());
    }

    #[test]
    fn the_reader_takes_any_order_and_the_absolute_type() {
        let reordered = format!(
            "https://link.trustoverip.org/t#_type={HCP_CONNECT_TYPE_ABSOLUTE}&_id={UUID}&_from={VID}"
        );
        assert!(read_hcp_connect_link(&reordered).is_some());
        let encoded = link().replace("did:key:", "did%3Akey%3A");
        assert_eq!(read_hcp_connect_link(&encoded).unwrap().client_vid, VID);
    }

    #[test]
    fn the_reader_refuses_what_keyring_refuses() {
        let l = link();
        let cases = [
            l.replace("https://link.trustoverip.org/t#", "https://example.org/t#"),
            l.replace("&_type=/vti/flow/hcp-connect/0.1", ""),
            format!("{l}&_exp=1"),
            format!("{l}&_id={UUID}"),
            l.replace("_id=", "_id"),
            l.replace(UUID, &UUID.to_uppercase()),
            l.replace(UUID, "0f8fad5b-d9cb-169f-a165-70867728950e"),
            l.replace(UUID, "0f8fad5b-d9cb-469f-c165-70867728950e"),
            l.replace(
                VID,
                "did:key:z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
            ),
            l.replace(VID, "did:webvh:QmScid:example.org"),
            l.replace("hcp-connect/0.1", "hcp-connect/0.2"),
            l.replace(UUID, "%ZZ"),
            l.replace("did:key:", "did%C3%28key:"),
            format!("{l}&_x={}", "a".repeat(MAX_LINK_BYTES)),
        ];
        for bad in cases {
            assert_eq!(read_hcp_connect_link(&bad), None, "{bad}");
        }
    }

    /// A valid link, padded: the absolute type (+28) and the VID's first characters
    /// percent-encoded (+2 each), which read back as the same link.
    fn padded(encoded: usize) -> String {
        let escaped: String = VID
            .chars()
            .take(encoded)
            .map(|c| format!("%{:02X}", c as u32))
            .chain(VID.chars().skip(encoded).map(String::from))
            .collect();
        format!(
            "https://link.trustoverip.org/t#_from={escaped}&_id={UUID}&_type={HCP_CONNECT_TYPE_ABSOLUTE}"
        )
    }

    #[test]
    fn an_escape_must_be_two_hex_digits_as_javascript_has_it() {
        assert_eq!(decode_uri_component("a%41b").as_deref(), Some("aAb"));
        for bad in ["%+1", "%-1", "% 1", "%1", "%", "%g0", "%0g"] {
            assert_eq!(decode_uri_component(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_byte_limit_holds_at_the_edge() {
        // A valid link's length is always even (166, +28 for the absolute type, +2 per escape), so the edge is
        // 250 read and 252 refused.
        assert_eq!(padded(28).len(), 250);
        assert_eq!(read_hcp_connect_link(&padded(28)).unwrap().client_vid, VID);
        assert_eq!(padded(29).len(), 252);
        assert_eq!(read_hcp_connect_link(&padded(29)), None);
    }

    #[test]
    fn the_writer_refuses_what_the_reader_would_refuse() {
        assert!(matches!(
            hcp_connect_link("did:webvh:QmScid:example.org", &format!("urn:uuid:{UUID}")),
            Err(HcpLinkError::VidNotAccepted(_))
        ));
        assert!(matches!(
            hcp_connect_link(VID, UUID),
            Err(HcpLinkError::BadThread(_))
        ));
        assert!(matches!(
            hcp_connect_link(VID, &format!("urn:uuid:{}", UUID.to_uppercase())),
            Err(HcpLinkError::BadThread(_))
        ));
        let long = format!("did:key:z6Mk{}", "z".repeat(300));
        assert!(matches!(
            hcp_connect_link(&long, &format!("urn:uuid:{UUID}")),
            Err(HcpLinkError::TooLong(_))
        ));
    }

    #[test]
    fn a_did_key_link_is_well_under_the_limit() {
        // The fixed parts are 110 bytes and an Ed25519 did:key is 56, so 166 in all.
        assert_eq!(link().len(), 166);
    }
}
