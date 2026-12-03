use nlab_codec::signal::Signal;

#[derive(Debug, Clone)]
pub enum Event {
    /// A host answered our broadcast request.
    ServerFound { network_id: u64, application_data: Vec<u8> },
    /// A signal addressed to us arrived from another network ID.
    SignalReceived { from: u64, signal: Signal },
}
