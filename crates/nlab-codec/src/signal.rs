//! Negotiation messages carried in `Packet::Message.data`: SDP offer/answer
//! and ICE candidates, wrapped in a plain text line instead of JSON.

use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalType {
    Offer,
    Answer,
    Candidate,
    Error,
}

impl SignalType {
    fn as_wire_str(self) -> &'static str {
        match self {
            SignalType::Offer => "CONNECTREQUEST",
            SignalType::Answer => "CONNECTRESPONSE",
            SignalType::Candidate => "CANDIDATEADD",
            SignalType::Error => "CONNECTERROR",
        }
    }
}

impl fmt::Display for SignalType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_wire_str())
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unknown signal type: {0}")]
pub struct UnknownSignalType(String);

impl FromStr for SignalType {
    type Err = UnknownSignalType;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "CONNECTREQUEST" => Ok(Self::Offer),
            "CONNECTRESPONSE" => Ok(Self::Answer),
            "CANDIDATEADD" => Ok(Self::Candidate),
            "CONNECTERROR" => Ok(Self::Error),
            other => Err(UnknownSignalType(other.to_string())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub kind: SignalType,
    pub connection_id: u64,
    pub data: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ParseSignalError {
    #[error("expected 3 space-separated fields, got {0}")]
    WrongFieldCount(usize),
    #[error("connection ID: {0}")]
    ConnectionId(#[from] std::num::ParseIntError),
    #[error(transparent)]
    Type(#[from] UnknownSignalType),
    #[error("error signal data is not a valid i32 error code: {0}")]
    BadErrorCode(String),
}

impl fmt::Display for Signal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.kind, self.connection_id, self.data)
    }
}

impl FromStr for Signal {
    type Err = ParseSignalError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // only the first two spaces are delimiters — data keeps the rest
        let mut parts = s.splitn(3, ' ');
        let (Some(type_str), Some(id_str), Some(data)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return Err(ParseSignalError::WrongFieldCount(s.split(' ').count()));
        };

        let kind: SignalType = type_str.parse()?;
        let connection_id: u64 = decimal_prefix(id_str, false)
            .parse()
            .map_err(ParseSignalError::ConnectionId)?;

        if kind == SignalType::Error {
            decimal_prefix(data, true)
                .parse::<i32>()
                .map_err(|_| ParseSignalError::BadErrorCode(data.to_string()))?;
        }

        Ok(Signal {
            kind,
            connection_id,
            data: data.to_string(),
        })
    }
}

// vanilla tolerates trailing junk after a number, so we match that
fn decimal_prefix(s: &str, allow_leading_minus: bool) -> &str {
    let bytes = s.as_bytes();
    let mut i = 0;
    if allow_leading_minus && bytes.first() == Some(&b'-') {
        i += 1;
    }
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    &s[..i]
}

// values are fixed by vanilla — don't reorder or insert variants
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ErrorCode {
    None = 0,
    DestinationNotLoggedIn,
    NegotiationTimeout,
    WrongTransportVersion,
    FailedToCreatePeerConnection,
    Ice,
    ConnectRequest,
    ConnectResponse,
    CandidateAdd,
    InactivityTimeout,
    FailedToCreateOffer,
    FailedToCreateAnswer,
    FailedToSetLocalDescription,
    FailedToSetRemoteDescription,
    NegotiationTimeoutWaitingForResponse,
    NegotiationTimeoutWaitingForAccept,
    IncomingConnectionIgnored,
    SignalingParsingFailure,
    SignalingUnknownError,
    SignalingUnicastMessageDeliveryFailed,
    SignalingBroadcastDeliveryFailed,
    SignalingMessageDeliveryFailed,
    SignalingTurnAuthFailed,
    SignalingFallbackToBestEffortDelivery,
    NoSignalingChannel,
    NotLoggedIn,
    SignalingFailedToSend,
    RelayServerConfigurationResultFailure,
    RelayServerConfigurationResultParsingErrorNoUrls,
    RelayServerConfigurationResultParsingErrorNoCreds,
    RelayServerConfigurationResultParsingErrorNoServers,
    RelayServerConfigurationResultParsingErrorNoExpiration,
    DataChannelClosed,
    InternalErrorJsonSerialization,
    InvalidArgument,
    GenericFailure,
    FailedToCreateIdentityAssertion,
    IdentityNotAllowed,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offer_roundtrip() {
        let signal = Signal {
            kind: SignalType::Offer,
            connection_id: 42,
            data: "v=0 o=- offer sdp with spaces in it".to_string(),
        };
        let text = signal.to_string();
        let parsed: Signal = text.parse().unwrap();
        assert_eq!(parsed, signal);
    }

    #[test]
    fn rejects_unknown_type() {
        let result: Result<Signal, _> = "NOTAREALTYPE 1 data".parse();
        assert!(matches!(result, Err(ParseSignalError::Type(_))));
    }

    #[test]
    fn error_signal_validates_code() {
        assert!("CONNECTERROR 1 5".parse::<Signal>().is_ok());
        assert!("CONNECTERROR 1 not-a-number".parse::<Signal>().is_err());
    }

    #[test]
    fn tolerates_trailing_text_after_connection_id() {
        let parsed: Signal = "CANDIDATEADD 42trailinggarbage candidate-str".parse().unwrap();
        assert_eq!(parsed.connection_id, 42);
    }
}
