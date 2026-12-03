//! SDP offer/answer encoding and parsing for NetherNet.
//!
//! NetherNet's SDP is hand-constructed rather than produced by a full
//! JSEP stack: one audio/video-shaped "application" media section
//! carrying ICE, DTLS and SCTP parameters, non-standard max-message-size,
//! and an optional base64-JSON identity attribute. We match that shape
//! exactly by building and parsing the text ourselves instead of going
//! through a general-purpose SDP library.

use base64::Engine;
use std::fmt::Write as _;
use std::net::IpAddr;

use super::identity::RemoteIdentity;
use super::types::{
    DtlsFingerprint, DtlsParameters, DtlsRole, IceCandidate, IceCandidateType, IceParameters,
    IceProtocol, SctpCapabilities,
};

/// Everything needed to start ICE, DTLS and SCTP on one side of a Conn, and
/// to encode or have been parsed from an SDP offer/answer.
#[derive(Debug, Clone)]
pub struct Description {
    pub ice: IceParameters,
    pub dtls: DtlsParameters,
    pub sctp: SctpCapabilities,
    pub identity: Option<RemoteIdentity>,
    /// Candidates embedded directly in the SDP. Only populated for
    /// non-trickle ICE (e.g. dedicated servers with trickle disabled);
    /// trickle candidates arrive later as separate Candidate signals.
    pub candidates: Vec<IceCandidate>,
}

/// SCTP capability advertised in the SDP is +1 the usable payload size, so
/// the sender can write exactly this many bytes of application data after
/// subtracting the 1-byte segment header.
pub const MAX_MESSAGE_SIZE: u32 = 262_143;

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("expected exactly one media section, found {0}")]
    WrongMediaSectionCount(usize),
    #[error("missing required attribute: {0}")]
    MissingAttribute(&'static str),
    #[error("invalid value for attribute {attr}: {value}")]
    InvalidAttribute { attr: &'static str, value: String },
    #[error("decode identity: {0}")]
    Identity(String),
    #[error("parse candidate: {0}")]
    Candidate(String),
}

impl Description {
    pub fn encode(&self) -> String {
        let mut s = String::new();

        // session-level lines
        let _ = write!(s, "v=0\r\n");
        let _ = write!(
            s,
            "o=- {} 2 IN IP4 127.0.0.1\r\n",
            random_session_id()
        );
        let _ = write!(s, "s=-\r\n");
        let _ = write!(s, "t=0 0\r\n");
        let _ = write!(s, "a=group:BUNDLE 0\r\n");
        let _ = write!(s, "a=extmap-allow-mixed\r\n");
        let _ = write!(s, "a=msid-semantic: WMS\r\n");

        if let Some(identity) = &self.identity {
            let json = serde_json::to_vec(identity).expect("RemoteIdentity always serializes");
            let encoded = base64::engine::general_purpose::STANDARD.encode(json);
            let _ = write!(s, "a=identity:{encoded}\r\n");
        }

        // media section: connection address is the default candidate's, if any
        let (conn_addr_type, conn_addr, conn_port) = self
            .default_candidate()
            .map(|c| {
                let addr_type = if c.address.parse::<IpAddr>().map(|ip| ip.is_ipv6()).unwrap_or(false) {
                    "IP6"
                } else {
                    "IP4"
                };
                (addr_type, c.address.clone(), c.port)
            })
            .unwrap_or(("IP4", "0.0.0.0".to_string(), 9));

        let _ = write!(
            s,
            "m=application {conn_port} UDP/DTLS/SCTP webrtc-datachannel\r\n"
        );
        let _ = write!(s, "c=IN {conn_addr_type} {conn_addr}\r\n");

        for (i, candidate) in self.candidates.iter().enumerate() {
            let _ = write!(s, "a={}\r\n", format_ice_candidate(i, candidate, &self.ice));
        }

        let _ = write!(
            s,
            "a=ice-ufrag:{}\r\n",
            self.ice.username_fragment
        );
        let _ = write!(s, "a=ice-pwd:{}\r\n", self.ice.password);
        let _ = write!(s, "a=ice-options:trickle\r\n");
        for fp in &self.dtls.fingerprints {
            let _ = write!(s, "a=fingerprint:{} {}\r\n", fp.algorithm, fp.value);
        }
        let _ = write!(s, "a=setup:{}\r\n", setup_str(self.dtls.role));
        let _ = write!(s, "a=mid:0\r\n");
        let _ = write!(s, "a=sctp-port:5000\r\n");
        let _ = write!(
            s,
            "a=max-message-size:{}\r\n",
            self.sctp.max_message_size + 1
        );

        s
    }

    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let lines: Vec<&str> = text.split("\r\n").filter(|l| !l.is_empty()).collect();

        // split into session-level lines (before the first "m=") and the
        // one media section's lines (from "m=" onward)
        let media_start = lines
            .iter()
            .position(|l| l.starts_with("m="))
            .ok_or(ParseError::WrongMediaSectionCount(0))?;
        let (session_lines, media_lines) = lines.split_at(media_start);

        let second_media = media_lines[1..]
            .iter()
            .position(|l| l.starts_with("m="));
        if second_media.is_some() {
            return Err(ParseError::WrongMediaSectionCount(2));
        }

        let find_attr = |lines: &[&str], key: &str| -> Option<String> {
            let prefix = format!("a={key}:");
            lines.iter().find_map(|l| {
                l.strip_prefix(&prefix).map(|v| v.to_string())
            })
        };

        // fingerprint and identity may be at session level or media level;
        // vanilla has been seen to put fingerprint at either.
        let fingerprint_attr = find_attr(media_lines, "fingerprint")
            .or_else(|| find_attr(session_lines, "fingerprint"))
            .ok_or(ParseError::MissingAttribute("fingerprint"))?;
        let mut fp_parts = fingerprint_attr.splitn(2, ' ');
        let (Some(fp_algorithm), Some(fp_value)) = (fp_parts.next(), fp_parts.next()) else {
            return Err(ParseError::InvalidAttribute {
                attr: "fingerprint",
                value: fingerprint_attr.clone(),
            });
        };

        let ufrag = find_attr(media_lines, "ice-ufrag")
            .ok_or(ParseError::MissingAttribute("ice-ufrag"))?;
        let pwd = find_attr(media_lines, "ice-pwd")
            .ok_or(ParseError::MissingAttribute("ice-pwd"))?;

        let setup = find_attr(media_lines, "setup")
            .ok_or(ParseError::MissingAttribute("setup"))?;
        let role = match setup.as_str() {
            "active" => DtlsRole::Client,
            "passive" => DtlsRole::Server,
            "actpass" => DtlsRole::Auto,
            other => {
                return Err(ParseError::InvalidAttribute {
                    attr: "setup",
                    value: other.to_string(),
                })
            }
        };

        let max_message_size_attr = find_attr(media_lines, "max-message-size")
            .ok_or(ParseError::MissingAttribute("max-message-size"))?;
        let max_message_size: u32 = max_message_size_attr
            .parse()
            .map_err(|_| ParseError::InvalidAttribute {
                attr: "max-message-size",
                value: max_message_size_attr.clone(),
            })?;
        if max_message_size <= 1 {
            return Err(ParseError::InvalidAttribute {
                attr: "max-message-size",
                value: max_message_size_attr,
            });
        }

        let identity = if let Some(encoded) = find_attr(session_lines, "identity") {
            let json = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|e| ParseError::Identity(e.to_string()))?;
            let identity: RemoteIdentity =
                serde_json::from_slice(&json).map_err(|e| ParseError::Identity(e.to_string()))?;
            if !identity.is_valid() {
                return Err(ParseError::Identity("malformed identity attribute".into()));
            }
            Some(identity)
        } else {
            None
        };

        let mut candidates = Vec::new();
        for line in session_lines.iter().chain(media_lines.iter()) {
            if let Some(value) = line.strip_prefix("a=candidate:") {
                candidates.push(
                    parse_ice_candidate(value).map_err(ParseError::Candidate)?,
                );
            }
        }

        Ok(Description {
            ice: IceParameters {
                username_fragment: ufrag,
                password: pwd,
            },
            dtls: DtlsParameters {
                role,
                fingerprints: vec![DtlsFingerprint {
                    algorithm: fp_algorithm.to_string(),
                    value: fp_value.to_string(),
                }],
            },
            sctp: SctpCapabilities { max_message_size },
            identity,
            candidates,
        })
    }

    /// Picks the candidate libwebrtc would use as the media section's
    /// connection address: prefer host over server-reflexive over relay,
    /// and prefer IPv4 over IPv6 at equal or higher preference.
    fn default_candidate(&self) -> Option<&IceCandidate> {
        let mut best: Option<(&IceCandidate, u8, u16)> = None;
        for c in &self.candidates {
            if !matches!(c.protocol, IceProtocol::Udp) || c.component != 1 {
                continue;
            }
            let family = if c.address.parse::<IpAddr>().map(|ip| ip.is_ipv6()).unwrap_or(false) {
                6u8
            } else {
                4u8
            };
            let pref = type_preference(c.typ);
            let replace = match best {
                None => true,
                Some((_, best_family, best_pref)) => {
                    !(pref <= best_pref && best_family == family) && !(best_family == 4 && family == 6)
                }
            };
            if replace {
                best = Some((c, family, pref));
            }
        }
        best.map(|(c, _, _)| c)
    }
}

fn type_preference(typ: IceCandidateType) -> u16 {
    match typ {
        IceCandidateType::Host => 1,
        IceCandidateType::Srflx => 2,
        IceCandidateType::Relay => 3,
    }
}

fn setup_str(role: DtlsRole) -> &'static str {
    match role {
        DtlsRole::Client => "active",
        DtlsRole::Server => "passive",
        DtlsRole::Auto => "actpass",
    }
}

fn random_session_id() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    // not cryptographically meaningful, SDP just wants a unique-ish number
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Formats one local candidate as the value of an `a=candidate:` line.
/// `index` becomes a synthetic "network-id" extension, matching what
/// vanilla appends after the standard ICE candidate fields.
fn format_ice_candidate(index: usize, c: &IceCandidate, ice: &IceParameters) -> String {
    let typ = match c.typ {
        IceCandidateType::Host => "host",
        IceCandidateType::Srflx => "srflx",
        IceCandidateType::Relay => "relay",
    };
    let proto = match c.protocol {
        IceProtocol::Udp => "udp",
        IceProtocol::Tcp => "tcp",
    };

    let mut s = format!(
        "candidate:{} {} {} {} {} {} typ {}",
        c.foundation, c.component, proto, c.priority, c.address, c.port, typ
    );
    if let (Some(addr), Some(port)) = (&c.related_address, c.related_port) {
        let _ = write!(s, " raddr {addr} rport {port}");
    }
    let _ = write!(s, " generation 0");
    let _ = write!(s, " ufrag {}", ice.username_fragment);
    let _ = write!(s, " network-id {}", index + 1);
    s
}

fn parse_ice_candidate(value: &str) -> Result<IceCandidate, String> {
    // candidate:<foundation> <component> <proto> <priority> <address> <port> typ <type> [raddr <addr> rport <port>] ...
    let parts: Vec<&str> = value.split_whitespace().collect();
    if parts.len() < 8 {
        return Err(format!("too few fields in candidate line: {value}"));
    }

    let foundation = parts[0].strip_prefix("candidate:").unwrap_or(parts[0]).to_string();
    let component: u16 = parts[1].parse().map_err(|_| "bad component".to_string())?;
    let protocol = match parts[2].to_ascii_lowercase().as_str() {
        "udp" => IceProtocol::Udp,
        "tcp" => IceProtocol::Tcp,
        other => return Err(format!("unknown protocol: {other}")),
    };
    let priority: u32 = parts[3].parse().map_err(|_| "bad priority".to_string())?;
    let address = parts[4].to_string();
    let port: u16 = parts[5].parse().map_err(|_| "bad port".to_string())?;
    if parts[6] != "typ" {
        return Err(format!("expected 'typ', got {}", parts[6]));
    }
    let typ = match parts[7] {
        "host" => IceCandidateType::Host,
        "srflx" => IceCandidateType::Srflx,
        "relay" => IceCandidateType::Relay,
        other => return Err(format!("unknown candidate type: {other}")),
    };

    let mut related_address = None;
    let mut related_port = None;
    let mut tcp_type = String::new();
    let mut i = 8;
    while i + 1 < parts.len() {
        match parts[i] {
            "raddr" => related_address = Some(parts[i + 1].to_string()),
            "rport" => related_port = parts[i + 1].parse().ok(),
            "tcptype" => tcp_type = parts[i + 1].to_string(),
            _ => {}
        }
        i += 2;
    }

    Ok(IceCandidate {
        foundation,
        priority,
        address,
        protocol,
        port,
        component,
        typ,
        related_address,
        related_port,
        tcp_type,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_description() -> Description {
        Description {
            ice: IceParameters {
                username_fragment: "abcd".to_string(),
                password: "0123456789012345678901".to_string(),
            },
            dtls: DtlsParameters {
                role: DtlsRole::Auto,
                fingerprints: vec![DtlsFingerprint {
                    algorithm: "sha-256".to_string(),
                    value: "AA:BB:CC".to_string(),
                }],
            },
            sctp: SctpCapabilities {
                max_message_size: MAX_MESSAGE_SIZE,
            },
            identity: None,
            candidates: vec![IceCandidate {
                foundation: "1".to_string(),
                priority: 2122260223,
                address: "192.168.1.5".to_string(),
                protocol: IceProtocol::Udp,
                port: 54321,
                component: 1,
                typ: IceCandidateType::Host,
                related_address: None,
                related_port: None,
                tcp_type: String::new(),
            }],
        }
    }

    #[test]
    fn encode_parse_roundtrip() {
        let desc = sample_description();
        let encoded = desc.encode();
        let parsed = Description::parse(&encoded).unwrap();

        assert_eq!(parsed.ice.username_fragment, desc.ice.username_fragment);
        assert_eq!(parsed.ice.password, desc.ice.password);
        assert_eq!(parsed.dtls.fingerprints[0].algorithm, "sha-256");
        assert_eq!(parsed.dtls.fingerprints[0].value, "AA:BB:CC");
        // encode adds +1 to the wire value; parse stores the raw SDP number
        assert_eq!(parsed.sctp.max_message_size, desc.sctp.max_message_size + 1);
        assert_eq!(parsed.candidates.len(), 1);
        assert_eq!(parsed.candidates[0].address, "192.168.1.5");
        assert_eq!(parsed.candidates[0].port, 54321);
    }

    #[test]
    fn rejects_missing_max_message_size() {
        let text = "v=0\r\n\
            o=- 1 2 IN IP4 127.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n\
            c=IN IP4 0.0.0.0\r\n\
            a=ice-ufrag:abcd\r\n\
            a=ice-pwd:0123456789012345678901\r\n\
            a=fingerprint:sha-256 AA:BB:CC\r\n\
            a=setup:actpass\r\n";
        assert!(matches!(
            Description::parse(text),
            Err(ParseError::MissingAttribute("max-message-size"))
        ));
    }

    #[test]
    fn rejects_two_media_sections() {
        let text = "v=0\r\n\
            m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n\
            m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n";
        assert!(matches!(
            Description::parse(text),
            Err(ParseError::WrongMediaSectionCount(2))
        ));
    }
}
