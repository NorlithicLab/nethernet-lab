//! Runs LAN discovery on a real socket: broadcasting, answering, and
//! tracking peers. Wire format itself lives in nlab-codec.

mod events;
mod listener;

pub use events::Event;
pub use listener::{ListenConfig, Listener, ListenerError};
