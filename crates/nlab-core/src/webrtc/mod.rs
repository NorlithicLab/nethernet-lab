//! The WebRTC-based connection layer: SDP description handling first,
//! with the actual ICE/DTLS/SCTP transports and Conn to follow.

pub mod description;
pub mod identity;
pub mod types;

pub use description::{Description, ParseError as DescriptionParseError, MAX_MESSAGE_SIZE};
