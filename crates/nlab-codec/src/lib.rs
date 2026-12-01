//! NetherNet wire formats: LAN discovery packets and signal messages.
//! Pure encode/decode, no sockets or networking.

pub mod discovery;
pub mod signal;
mod varint;
