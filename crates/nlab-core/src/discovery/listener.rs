use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::Rng;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};
use tokio::time;

use nlab_codec::discovery::{self, Packet, ServerData};
use nlab_codec::signal::Signal;

use super::events::Event;

const BROADCAST_INTERVAL: Duration = Duration::from_secs(2);
const PEER_LIFETIME: Duration = Duration::from_secs(60);
const RESPONSE_LIFETIME: Duration = Duration::from_secs(5);
const MAX_UDP_PACKET: usize = 65_535;

#[derive(Debug, thiserror::Error)]
pub enum ListenerError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("no known address for network ID {0}")]
    UnknownPeer(u64),
}

pub struct ListenConfig {
    pub network_id: u64,
    /// Where to send Request broadcasts. None disables broadcasting — set
    /// this if you only want to answer other hosts, not discover them.
    pub broadcast_address: Option<SocketAddr>,
}

impl Default for ListenConfig {
    fn default() -> Self {
        Self {
            network_id: rand::thread_rng().gen(),
            broadcast_address: Some(SocketAddr::from(([255, 255, 255, 255], discovery::PORT))),
        }
    }
}

struct Peer {
    addr: SocketAddr,
    last_seen: Instant,
}

struct Response {
    data: Vec<u8>,
    at: Instant,
}

struct Shared {
    socket: UdpSocket,
    network_id: u64,
    peers: Mutex<HashMap<u64, Peer>>,
    responses: Mutex<HashMap<u64, Response>>,
    server_data: Mutex<Option<Vec<u8>>>,
    events: mpsc::Sender<Event>,
}

/// A running LAN discovery socket: broadcasts Request packets, answers
/// them if server data has been set, and routes incoming signals out
/// through the event channel.
pub struct Listener {
    shared: Arc<Shared>,
    broadcast_task: tokio::task::JoinHandle<()>,
    read_task: tokio::task::JoinHandle<()>,
}

impl Listener {
    /// Binds the socket and spawns the broadcast and read loops. Events
    /// (discovered servers, incoming signals) arrive on the returned
    /// receiver until the Listener is dropped.
    pub async fn bind(
        addr: SocketAddr,
        config: ListenConfig,
    ) -> Result<(Self, mpsc::Receiver<Event>), ListenerError> {
        let socket = UdpSocket::bind(addr).await?;
        socket.set_broadcast(true)?;

        let (tx, rx) = mpsc::channel(128);

        let shared = Arc::new(Shared {
            socket,
            network_id: config.network_id,
            peers: Mutex::new(HashMap::new()),
            responses: Mutex::new(HashMap::new()),
            server_data: Mutex::new(None),
            events: tx,
        });

        let broadcast_task = tokio::spawn(broadcast_loop(
            shared.clone(),
            config.broadcast_address,
        ));
        let read_task = tokio::spawn(read_loop(shared.clone()));

        Ok((
            Self {
                shared,
                broadcast_task,
                read_task,
            },
            rx,
        ))
    }

    pub fn network_id(&self) -> u64 {
        self.shared.network_id
    }

    pub async fn set_server_data(&self, data: &ServerData) -> std::io::Result<()> {
        let mut buf = Vec::new();
        data.write(&mut buf)?;
        *self.shared.server_data.lock().await = Some(buf);
        Ok(())
    }

    /// Hosts that answered within the last 5 seconds, same window vanilla
    /// uses for the LAN world list.
    pub async fn responses(&self) -> HashMap<u64, Vec<u8>> {
        let now = Instant::now();
        let mut responses = self.shared.responses.lock().await;
        responses.retain(|_, r| now.duration_since(r.at) <= RESPONSE_LIFETIME);
        responses.iter().map(|(id, r)| (*id, r.data.clone())).collect()
    }

    pub async fn signal(&self, recipient: u64, signal: &Signal) -> Result<(), ListenerError> {
        let addr = {
            let mut peers = self.shared.peers.lock().await;
            prune_peers(&mut peers);
            peers
                .get(&recipient)
                .map(|p| p.addr)
                .ok_or(ListenerError::UnknownPeer(recipient))?
        };

        let packet = Packet::Message {
            recipient_id: recipient,
            data: signal.to_string(),
        };
        send(&self.shared, &packet, addr).await?;
        Ok(())
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.broadcast_task.abort();
        self.read_task.abort();
    }
}

async fn send(shared: &Shared, packet: &Packet, addr: SocketAddr) -> std::io::Result<()> {
    let bytes = discovery::marshal(packet, shared.network_id);
    shared.socket.send_to(&bytes, addr).await?;
    Ok(())
}

async fn broadcast_loop(shared: Arc<Shared>, target: Option<SocketAddr>) {
    let Some(target) = target else { return };
    let mut ticker = time::interval(BROADCAST_INTERVAL);
    loop {
        ticker.tick().await;
        if let Err(e) = send(&shared, &Packet::Request, target).await {
            // a broadcast send failing once isn't fatal, just try again next tick
            eprintln!("nlab-core: broadcast failed: {e}");
        }
    }
}

async fn read_loop(shared: Arc<Shared>) {
    let mut buf = vec![0u8; MAX_UDP_PACKET];
    loop {
        let (n, addr) = match shared.socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("nlab-core: socket read failed: {e}");
                return;
            }
        };

        match discovery::unmarshal(&buf[..n]) {
            Ok((packet, sender_id)) => handle_packet(&shared, packet, sender_id, addr).await,
            Err(e) => eprintln!("nlab-core: dropped unparseable packet from {addr}: {e}"),
        }
    }
}

async fn handle_packet(shared: &Shared, packet: Packet, sender_id: u64, addr: SocketAddr) {
    if sender_id == shared.network_id {
        return;
    }

    // only responses and messages locate a peer, matching vanilla
    if !matches!(packet, Packet::Request) && sender_id != 0 {
        let mut peers = shared.peers.lock().await;
        prune_peers(&mut peers);
        peers.insert(
            sender_id,
            Peer {
                addr,
                last_seen: Instant::now(),
            },
        );
    }

    match packet {
        Packet::Request => handle_request(shared, addr).await,
        Packet::Response { application_data } => {
            handle_response(shared, sender_id, application_data).await
        }
        Packet::Message { recipient_id, data } => {
            handle_message(shared, sender_id, recipient_id, data).await
        }
    }
}

async fn handle_request(shared: &Shared, addr: SocketAddr) {
    let data = shared.server_data.lock().await.clone();
    let Some(data) = data else { return };

    let packet = Packet::Response {
        application_data: data,
    };
    if let Err(e) = send(shared, &packet, addr).await {
        eprintln!("nlab-core: failed to answer request from {addr}: {e}");
    }
}

async fn handle_response(shared: &Shared, sender_id: u64, data: Vec<u8>) {
    shared.responses.lock().await.insert(
        sender_id,
        Response {
            data: data.clone(),
            at: Instant::now(),
        },
    );
    let _ = shared
        .events
        .send(Event::ServerFound {
            network_id: sender_id,
            application_data: data,
        })
        .await;
}

async fn handle_message(shared: &Shared, sender_id: u64, recipient_id: u64, data: String) {
    if recipient_id != shared.network_id {
        return;
    }
    // vanilla sends bare "Ping" keepalives on this channel, not real signals
    if data.is_empty() || data == "Ping" {
        return;
    }

    match data.parse::<Signal>() {
        Ok(signal) => {
            let _ = shared
                .events
                .send(Event::SignalReceived {
                    from: sender_id,
                    signal,
                })
                .await;
        }
        Err(e) => eprintln!("nlab-core: dropped unparseable signal from {sender_id}: {e}"),
    }
}

fn prune_peers(peers: &mut HashMap<u64, Peer>) {
    let now = Instant::now();
    peers.retain(|_, p| now.duration_since(p.last_seen) < PEER_LIFETIME);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn two_listeners_discover_each_other() {
        let (server, _server_events) = Listener::bind(
            "127.0.0.1:0".parse().unwrap(),
            ListenConfig {
                network_id: 111,
                broadcast_address: None, // server only answers, doesn't broadcast
            },
        )
        .await
        .unwrap();

        let data = ServerData {
            server_name: "Test Server".to_string(),
            protocol: 1,
            version: "1.0.0".to_string(),
            level_name: "Test World".to_string(),
            game_type: 0,
            player_count: 0,
            max_player_count: 4,
            editor_world: false,
            hardcore: false,
            accepts_online_auth: false,
            accepts_self_signed_auth: true,
            nonce: "test".to_string(),
            connection_type: 4,
        };
        server.set_server_data(&data).await.unwrap();

        let server_addr = server.shared.socket.local_addr().unwrap();

        let (client, mut client_events) = Listener::bind(
            "127.0.0.1:0".parse().unwrap(),
            ListenConfig {
                network_id: 222,
                broadcast_address: Some(server_addr),
            },
        )
        .await
        .unwrap();

        let event = tokio::time::timeout(Duration::from_secs(5), client_events.recv())
            .await
            .expect("timed out waiting for discovery")
            .expect("event channel closed");

        match event {
            Event::ServerFound { network_id, application_data } => {
                assert_eq!(network_id, 111);
                let decoded = ServerData::read(&mut &application_data[..]).unwrap();
                assert_eq!(decoded, data);
            }
            other => panic!("expected ServerFound, got {other:?}"),
        }

        drop(server);
        drop(client);
    }
}
