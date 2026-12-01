//! LAN discovery wire format: the UDP broadcast on port 7551 used to find
//! worlds on the local network. Sockets and timing live in nlab-core.

mod crypto;
mod header;
mod packet;
mod server_data;

pub const PORT: u16 = 7551;

pub use packet::{Packet, UnmarshalError, marshal, unmarshal};
pub use server_data::{GameType, ServerData};
