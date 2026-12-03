//! Plain data types mirroring what the real ICE/DTLS/SCTP transports expose.
//! Kept separate from whatever WebRTC crate ends up providing the actual
//! transports, so the SDP/description code can be written and tested
//! without pulling that crate in yet.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceCandidateType {
    Host,
    Srflx, // server-reflexive, learned from a STUN server
    Relay, // relayed through a TURN server
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceProtocol {
    Udp,
    Tcp,
}

#[derive(Debug, Clone, PartialEq)]
pub struct IceCandidate {
    pub foundation: String,
    pub priority: u32,
    pub address: String,
    pub protocol: IceProtocol,
    pub port: u16,
    pub component: u16,
    pub typ: IceCandidateType,
    pub related_address: Option<String>,
    pub related_port: Option<u16>,
    pub tcp_type: String,
}

#[derive(Debug, Clone)]
pub struct IceParameters {
    pub username_fragment: String,
    pub password: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtlsRole {
    /// We send ClientHello.
    Client,
    /// We wait for the remote's ClientHello.
    Server,
    /// Let the remote side decide; only valid in an offer.
    Auto,
}

#[derive(Debug, Clone)]
pub struct DtlsFingerprint {
    pub algorithm: String,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct DtlsParameters {
    pub role: DtlsRole,
    pub fingerprints: Vec<DtlsFingerprint>,
}

#[derive(Debug, Clone, Copy)]
pub struct SctpCapabilities {
    pub max_message_size: u32,
}
