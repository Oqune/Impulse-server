<div align="center">

<img src="assets/brand/readme-banner.png" alt="Impulse Server" width="100%">

# Impulse Server

**WebTransport (QUIC) Relay Research Prototype for Encrypted Messaging**

[English](README.md) | [Русский](README.ru.md)

[![Rust](https://img.shields.io/badge/Rust-1.88%2B-DEA584?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![Transport](https://img.shields.io/badge/Transport-WebTransport%20%2F%20QUIC-00E5FF)](https://w3c.github.io/webtransport/)
[![Security](https://img.shields.io/badge/Security-Encrypted%20Content%20Relay-22c55e)](#security)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/Oqune/Impulse-server/actions/workflows/server-build.yml/badge.svg)](https://github.com/Oqune/Impulse-server/actions/workflows/server-build.yml)
[![Release](https://img.shields.io/github/v/release/Oqune/Impulse-server?label=latest&color=7928CA)](https://github.com/Oqune/Impulse-server/releases)

</div>

> **Prototype status:** Research relay for isolated-network messaging; it is not certified or validated for critical-infrastructure/high-assurance production use. The relay does not decrypt message bodies, but it sees routing identifiers and timing and broadcasts packets to connected clients. Hybrid post-quantum TLS negotiation has not been verified in the runtime.
>
> Android Client: [Oqune/Impulse-client](https://github.com/Oqune/Impulse-client).

---

### Core Specifications

| Parameter | Implementation | Details |
| :--- | :--- | :--- |
| **Networking** | `wtransport` 0.7 (QUIC / TLS 1.3) | Single UDP port (default 4433), IPv4/IPv6 Dual-Stack (`[::]:4433`, fallback to `0.0.0.0:4433`), connection migration |
| **Relay Security** | Encrypted-content relay | Message bodies opaque; outer routing identifiers visible; packets broadcast to connected clients |
| **Authentication** | Argon2id v19 + HMAC-SHA-256 | Generated hashes use OWASP baseline ($m=47104, t=3, p=1$); configured hashes are bounded to $m=47104..65536$, $t=3..6$, $p=1..2$ and the exact tuple is advertised in `AuthChallenge`. |
| **TLS Lifecycle** | ECDSA P-256 (Self-Signed) | 14-day lifetime, automatic live rotation with 4-day overlap |
| **Memory Storage** | In-RAM Ring Buffer | Monotonic 64-bit sequence IDs, 72h TTL, max 10,000 messages, 64 MiB aggregate payload budget, 1 MB per payload |
| **Management** | Three-Column TUI (`ratatui`) | Telemetry dashboard, ASCII TOFU QR, live session monitor |

---

## Overview

Impulse is a research-prototype relay server for encrypted messaging. Clients
encrypt message bodies locally; the relay sees outer sender/recipient
identifiers and timestamps, stores packets in RAM (configured 72h TTL), and
broadcasts them to connected clients. Recipient filtering and decryption happen
on clients. This does not hide communication metadata or relationships.

Key design points:

- **Transport:** WebTransport over QUIC only (`wtransport` 0.7), TLS 1.3 mandatory.
- **Protocol:** length-prefixed binary frames, opcodes `0x11`–`0x34`, little-endian.
- **Auth:** `AuthChallenge` (0x11) with a 16-byte nonce + Argon2id salt + params → client
  HMAC-SHA-256 response (`Auth`, 0x12) → constant-time verification.
- **TLS / Certificates:** self-signed **ECDSA P-256**, valid **14 days**, rotated
  automatically with a **4-day overlap**. PEM persisted with `0600` (Unix) /
  restricted DACL (Windows).
- **TOFU:** QR code with `impulse-cert:<sha256>`; clients pin
  `serverCertificateHashes`. Rotation is announced via `NewCertHash` (0x22).
- **Storage:** in-RAM ring buffer, 72h TTL, capped at `10_000` messages and
  **64 MiB aggregate payload bytes** (record/container overhead is additional),
  with a 1 MB per-payload limit.
- **Relay:** broadcast + `Sync { last_seen_id }` catch-up in bounded pages of at
  most 499 messages and 4 MiB per `SyncResponse`; up to 16 Sync operations and
  16 encoded response frames are admitted concurrently (64 MiB maximum encoded
  Sync frames in flight). Sync operation and response write/flush each have a
  30 s deadline. Key-exchange replay is capped at 16 packets / 64 KiB per
  session and cleared on disconnect.
- **Admin:** responsive **three-column TUI** — Info/QR/Cert | Users + Sessions |
  Logs — with live user stats, log filters, search, and QR focus.

## Build & run

```bash
cargo build --release
./target/release/impulse-server
```

On first launch (no `config.toml`, no `--password-hash`) the server asks for a
client password interactively, writes a minimal `config.toml`, and starts. For
explicit setup:

```bash
./target/release/impulse-server --init
```

`--init` prompts for the password and optionally the bind address, cert
directory, and extra SANs, then writes `config.toml` (`--force` overwrites).
Headless environments (systemd, Docker) must configure the password hash first —
the server refuses to start without one:

```bash
./target/release/impulse-server --hash-password yourpassword
```

CLI flags always override the config file; `--license` prints the MIT license.

| Flag | Short | Description | Default |
|------|-------|-------------|---------|
| `--bind`, `--host` | | Bind address or host (IPv4/IPv6 Dual-Stack `[::]:4433`, fallback to `0.0.0.0:4433`) | from config / `[::]:4433` |
| `--port` | `-p` | WebTransport (QUIC) listen port | from config / `4433` |
| `--cert-dir` | | Directory for the generated certificate/key | `cert_data` |
| `--san` | | Extra SAN (DNS name or IP) for the self-signed cert (repeatable) | _none_ |
| `--password-hash` | | Argon2id encoded hash of the client password (required) | _none_ |
| `--config` | | Path to a TOML config file; auto-discovered as `config.toml` in the working directory, then next to the executable | auto-discover |
| `--init` | | Interactively create `config.toml` (password, address, SANs), then exit | _none_ |
| `--force` | | Overwrite an existing `config.toml` when used with `--init` | _none_ |
| `--license` | | Print the MIT license text and exit | _none_ |

`password_hash` is **required** — there is no insecure default. Configure it
with `--init`, `--password-hash <hash>`, or `server.password_hash` in `config.toml`.

## Example deployment configuration

### Requirements

- **Rust 1.88+** (edition 2024) to build from source.
- A **UDP-reachable** port (QUIC runs over UDP). Open/forward it in firewalls /
  security groups.
- **Root/administrator is NOT required** — bind a high port (e.g. `4433`) instead
  of `443`. The QR/TOFU flow lets clients trust a self-signed cert, so no public
  CA is needed.

Run with `RUST_LOG=info` (or `warn`) to avoid debug-level hex dump I/O; the
filter applies to the TUI log stream too. Rolling logs land in `logs/` (daily
rotation, 7-day retention).

```bash
RUST_LOG=info ./target/release/Impulse-server --config config.toml
```

### Systemd service (Linux)

Create `/etc/systemd/system/impulse-server.service`:

```ini
[Unit]
Description=Impulse Server
After=network.target

[Service]
Type=simple
User=impulse
WorkingDirectory=/opt/impulse-server
ExecStart=/opt/impulse-server/Impulse-server --config /opt/impulse-server/config.toml
Restart=on-failure
RestartSec=5
Environment=RUST_LOG=info

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now impulse-server
```

### Docker

```dockerfile
FROM rust:1.88-slim AS builder
WORKDIR /app
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/Impulse-server /usr/local/bin/impulse-server
COPY config.toml /etc/impulse-server/config.toml
VOLUME /var/lib/impulse-server/cert_data /var/log/impulse-server
EXPOSE 4433/udp
ENV RUST_LOG=info
ENTRYPOINT ["impulse-server", "--config", "/etc/impulse-server/config.toml"]
```

```bash
docker build -t impulse-server .
docker run -d \
  --name impulse \
  --restart unless-stopped \
  -v cert_data:/var/lib/impulse-server/cert_data \
  -v impulse_logs:/var/log/impulse-server \
  -p 4433:4433/udp \
  impulse-server
```

### NixOS

```console
$ nix build github:Oqune/Impulse-server
$ ./result/bin/impulse-server --help
```

Or install into your profile:

```console
$ nix profile install github:Oqune/Impulse-server
```

### Firewall

QUIC uses UDP. Ensure the chosen port is allowed:

```bash
# ufw (Ubuntu/Debian)
sudo ufw allow 4433/udp

# firewalld (RHEL/CentOS/Fedora)
sudo firewall-cmd --add-port=4433/udp --permanent && sudo firewall-cmd --reload

# Windows PowerShell
New-NetFirewallRule -DisplayName "Impulse QUIC" -Direction Inbound -Protocol UDP -LocalPort 4433 -Action Allow
```

## Platforms & downloads

Impulse-server is portable Rust (edition 2024). On every tagged release the CI
builds release binaries for the targets below.

| Platform | Target triple | Build | Runtime-tested | Notes |
|----------|---------------|-------|----------------|-------|
| Linux (x86-64) | `x86_64-unknown-linux-gnu` | CI build | CI `cargo test` | Recommended for servers |
| Linux (ARM64) | `aarch64-unknown-linux-gnu` | CI build (cross) | Build only | AWS Graviton, Pi 4 (64-bit); expected stable, not runtime-tested in CI |
| Linux (ARMv7) | `armv7-unknown-linux-gnueabihf` | CI build (cross) | Build only | Pi 2/3, 32-bit OS; expected stable |
| Linux (RISC-V 64) | `riscv64gc-unknown-linux-gnu` | CI build (cross) | Build only | VisionFive 2; expected stable |
| Windows (x86-64) | `x86_64-pc-windows-msvc` | CI build | Build only | Console app, binds UDP/QUIC directly |
| Windows (ARM64) | `aarch64-pc-windows-msvc` | CI build | Build only | Windows on ARM |
| FreeBSD / BSDs | `x86_64-unknown-freebsd` | Not in CI | Manual only | `aws-lc-sys` has no FreeBSD cross sysroot; native toolchain required |

**Legend:** "CI build" = compiled by the release pipeline; "runtime-tested" =
`cargo test` actually executed on that target. Only `x86_64-unknown-linux-gnu`
runs the test suite in CI; cross/Windows targets are compiled but their test
binaries are not executed in the pipeline — they are expected to work (same
Rust/QUIC code path) but are **not** verified by CI beyond a successful build.

Prebuilt binaries for every CI target are attached to each GitHub Release;
`.deb`/`.rpm` packages are built for **Linux x86-64 and ARM64 only**. Artifacts
follow `ImpulseServer-<version>-<os>-<arch>.<ext>`, e.g.
`ImpulseServer-2.7.2-linux-amd64.tar.gz` or
`ImpulseServer-2.7.2-windows-arm64.zip`. Archives include the binary, project license and third-party notices — config is created on first run or via `--init`.

**Android client** (separate repo, `Oqune/Impulse-client`): release APKs are
built locally and uploaded to GitHub Releases per ABI (arm64-v8a, armeabi-v7a,
x86_64, x86 + universal). JVM unit tests pass; on-device/instrumented tests
and broad device field-testing are **not** automated — see the client README
for the current device-support status.

## Protocol (binary, little-endian)

All frames: `[opcode: u8][...fields]`. Length-prefixed blobs are `u32 len`
followed by `len` bytes.

| Opcode | Domain | Dir | Name | Fields |
|--------|--------|-----|------|--------|
| `0x11` | Auth | S→C | AuthChallenge | 16-byte nonce + `u32 LE salt_len` + B64 Argon2id salt + `u32 LE params_len` + params |
| `0x12` | Auth | C→S | Auth | `u32 LE hmac_len=32` + 32 raw HMAC-SHA-256 proof bytes |
| `0x13` | Auth | S→C | AuthResult | `u8` status (`0x01`=success, `0x00`=failure) + optional `len`-prefixed error message |
| `0x21` | Session | both | Heartbeat | `u64` client_timestamp (echoed back) |
| `0x22` | Session | S→C | NewCertHash | exactly 32 raw SHA-256 bytes + `u64` unix expiry |
| `0x23` | Session | both | Disconnect | no payload (graceful close from either side) |
| `0x31` | Data | C→S / S→C | KeyExchangeKemDsa | combined ML-KEM + Dilithium3 public keys (relayed atomically) |
| `0x32` | Data | C→S / S→C | Data | C→S: `len`-prefixed payload. S→C: `u64 id`, `u64 ts`, `len`-prefixed payload |
| `0x33` | Data | C→S | Sync | `u64` last_seen_id |
| `0x34` | Data | S→C | SyncResponse | `u32` count, then per message: `u64 id`, `u64 ts`, `len`-prefixed payload |

The authoritative list is the `Opcode` enum in `src/protocol.rs`; it MUST stay in sync with the client's `transport/Protocol.kt`. Unknown/invalid client opcodes close the connection.

Unknown/invalid client opcodes close the connection. A client stream must open
within 15 s; unauthenticated challenge/auth processing has an absolute 30 s
deadline; authenticated idle streams close after 300 s. Sessions are capped at
1024 with a per-IP admission limit of 10 connections / 10 s. An incomplete
stream buffer is capped at 8 MiB per session, with a 512 MiB aggregate budget
across reader buffers (not a total-process-memory cap). Sync admission and each
response write/flush are bounded to 30 s; each response is at most 4 MiB and
499 messages. The parser validates declared packet length against the 1 MB
payload limit before allocating, preventing CPU-DoS via inflated length prefixes.

## Security

- Mandatory QUIC/TLS 1.3 transport (WebTransport).
- Short-lived ECDSA P-256 certs (14 d) with automatic rotation (4 d overlap),
  applied to the **live** TLS resolver without restart, announced via `NewCertHash`.
- TOFU fingerprint pinning via QR code + `NewCertHash`.
- Hybrid post-quantum TLS negotiation has not been verified in the runtime/test evidence.
- Encrypted message bodies are not decrypted by the relay; outer identifiers and timing are visible, and packets are broadcast.
- Ephemeral RAM-only storage, 72h TTL, at most 10,000 messages and 64 MiB
  aggregate retained payload bytes (container overhead is additional); 1 MB
  maximum payload.
- Passwords stored as Argon2id hashes; constant-time HMAC comparison.
- Per-IP rate limiting (10 connections / 10 s) and session caps against DoS.
- Idle sessions closed after 300 s.
- Private key file `0600` on Unix; exclusive DACL on Windows.
- No plaintext, passwords, or payloads are logged.

## Graceful shutdown

`Ctrl+C` / `SIGTERM` (or `q` in the TUI) stops accepting new sessions and drains
active writers. Logs roll daily in `logs/` with 7-day retention.

## Project layout

```
src/
  cert/        — ECDSA P-256 cert generation, rotation, TOFU fingerprint, FS persist
  storage/     — ephemeral in-RAM message log (TTL 72h, 10,000 entries / 64 MiB payload budget)
  protocol.rs  — binary wire frames; framing/limits live in protocol/
  relay/       — WebTransport endpoint, session handling, auth and broadcast relay
  ui/          — terminal UI: Server/Users/Sessions panels, logs, TOFU QR and live stats
  logging/     — tracing → TUI / rolling file bridge
  config/      — CLI parsing and config.toml loading
  cli/         — first-run and --init wizards, config writer
  lib.rs       — wiring + run() entry point
  main.rs      — binary entry point
tests/         — integration tests (handshake, relay, config, storage)
```

## License

MIT — see [LICENSE](LICENSE).

Before DEB/RPM packaging run `python3 scripts/notices.py`. See the [distribution review](docs/audit/2026-12-16-maintenance.md).
