# nethernet-lab

A Rust toolkit for testing Minecraft Bedrock's NetherNet transport (the WebRTC-based networking replacing RakNet) — interop checks, packet inspection, and (soon) fault injection and fuzzing.

> [!WARNING]
> Early development. Discovery and signal parsing work. WebRTC connections aren't wired up yet.

Not affiliated with Mojang Studios or Microsoft.

## Usage

```bash
git clone https://github.com/NorlithicLab/nethernet-lab.git
cd nethernet-lab
cargo build
cargo run -p nlab-cli -- probe --broadcast
```

## Crates

- `nlab-codec` — wire format: discovery packets, ServerData, signal parsing
- `nlab-core` — runtime: UDP listener, WebRTC connection logic (WIP)
- `nlab-cli` — the `nlab` binary

## License

Apache-2.0
