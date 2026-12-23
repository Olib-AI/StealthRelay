# StealthRelay

**A zero-knowledge WebSocket relay server for end-to-end encrypted peer connections by [Olib AI](https://www.olib.ai)**

Used in [StealthOS](https://www.stealthos.app) - The privacy-focused operating environment.

---

[![Rust 1.93+](https://img.shields.io/badge/Rust-1.93%2B-orange.svg)](https://www.rust-lang.org)
[![Docker](https://img.shields.io/badge/Docker-ghcr.io%2Folib--ai%2Fstealth--relay-blue.svg)](https://ghcr.io/olib-ai/stealth-relay)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![ConnectionPool Client](https://img.shields.io/badge/Client-ConnectionPool-purple.svg)](https://github.com/Olib-AI/ConnectionPool)

## Overview

StealthRelay is a self-hosted Rust relay server that routes WebSocket messages between [ConnectionPool](https://github.com/Olib-AI/ConnectionPool) peers without ever seeing their content. All application data is end-to-end encrypted using a Noise NK handshake (dual X25519 DH) with ChaCha20-Poly1305 session ciphers - the server handles only opaque blobs.

The relay operates on a zero-knowledge model: deploy it on your own infrastructure, claim ownership via a one-time QR code, and invite friends through cryptographically signed invitation URLs. The server authenticates hosts with Ed25519 signatures and protects against abuse with adaptive proof-of-work, per-IP rate limiting, and progressive blocking.

Optionally, the relay can also act as a **VPN-like network exit**: pool hosts (and the members they approve) tunnel TCP/UDP traffic through the relay, which opens the upstream sockets and bridges bytes back. The relay's IP becomes the visible exit address. TLS to the destination stays end-to-end (member ↔ destination). Hot-path bytes ride binary WebSocket frames on the same port - no second listener, no special proxy config. Off by default; opt in with `[tunnel] enabled = true`.

Five Rust crates, `#![forbid(unsafe_code)]` on all of them, 227 unit tests, and 30 E2E tests.

## Quick Start

### 1. Install

**One-line install** (Linux / macOS / Raspberry Pi):

```bash
curl -fsSL https://raw.githubusercontent.com/Olib-AI/StealthRelay/main/scripts/install.sh | bash
```

**Windows** (run PowerShell as Administrator):

```powershell
irm https://raw.githubusercontent.com/Olib-AI/StealthRelay/main/scripts/install.ps1 | iex
```

The installer downloads a pre-built binary, verifies its SHA256 checksum, creates a system service, and starts the server. No Docker, no dependencies. On Linux and macOS it also sets up a [weekly update](#updates).

> **Prefer Docker?** See [Docker Compose](#docker-compose) or [One-Click Cloud Deploy](#one-click-deploy) below.

### 2. Claim the Server

After installation, a **setup page** opens automatically in your browser:

<p align="center">
  <code>http://localhost:9092/setup?token=&lt;TOKEN&gt;</code>
</p>

The setup page displays a **QR code** - scan it with the StealthOS app to claim ownership. You can also copy the manual code from the page.

> **Security:** The setup page has its own listener (`server.setup_bind`, port 9092) and never shares the health/metrics port, which operators routinely publish. Reaching it needs a 256-bit token printed to the server console; the token buys a session cookie once and is then dropped from the URL. Five bad tokens lock the source address out for five minutes, and one hour after startup the page stops handing out the claim code entirely - restart the relay to open a new setup window.

> **Headless / Raspberry Pi?** The installer asks where the claim page should listen and defaults to `127.0.0.1:9092`. Answer `2` (or pass `--setup-lan`) to bind it to `0.0.0.0:9092` and claim from a laptop on the same network - a trusted LAN behind a router, never a machine with a public IP.

> **Remote server (SSH)?** With the default `127.0.0.1:9092` bind the page is not reachable remotely. Forward the port instead:
> ```bash
> ssh -L 9092:localhost:9092 user@your-server
> ```
> Then open `http://localhost:9092/setup?token=<TOKEN>` in your local browser. The token is printed in the server logs - check with `sudo journalctl -u stealth-relay | grep setup`.

> **Where is the claim code?** When the relay's output goes to a terminal, the claim code is printed in the startup banner as before. When it is being captured to a log - Docker, systemd, Fly, Render - the code is **withheld** and written to an owner-only file instead, because unlike the time-boxed setup token it stays valid until someone claims the server. Read it back on the server with:
> ```bash
> stealth-relay claim-code                       # native install
> docker exec stealth-relay stealth-relay claim-code
> fly ssh console -C "stealth-relay claim-code"
> ```
> Set `server.print_claim_code_to_log = true` if a deployment gives you no way to run that.

Open **StealthOS** → **Connection Pool** → **Host Remote Pool**:
- Enter your relay's domain (`relay.example.com`). The app connects over TLS only, so a plain `ip:port` does not work: put the relay behind [Cloudflare Tunnel](#cloudflare-tunnel), a hosting provider or a reverse proxy with a certificate
- Tap **Scan QR Code** and point your camera at the setup page
- Or tap **Enter Code Manually** and paste the code

The server is now bound to your device. A **recovery key** is shown once - **save it securely**. It is the only way to reclaim the server if you lose your device.

### 3. Create an Invitation in the App

Once claimed, tap **"Invite a Friend"** in the pool lobby. Share the generated link or QR code.

### 4. Share and Connect

When friends open the invitation:
- The server forwards their join request to you
- You approve or reject from your device
- Any connected member can also create invite links - but **you always approve**

Chat, play games, share files - all end-to-end encrypted. The server routes messages but can never read them.

## How It Works

```mermaid
sequenceDiagram
    participant Host as You - Host
    participant Server as Your Server
    participant Friends as Friends

    Host->>Server: 1. Install (one-liner)
    Host->>Server: 2. Scan QR from setup page
    Note over Server: Server claimed

    Host->>Server: 3. Create invitation
    Server->>Friends: 4. Share link/QR

    Friends->>Server: Join request
    Server->>Host: 5. Approve join
    Host->>Server: Approved

    Host--)Friends: E2E encrypted messages
    Friends--)Host: E2E encrypted messages
    Note over Server: Server sees only opaque blobs
```

## Features

### Protocol Security

- **Noise NK handshake** - Dual X25519 Diffie-Hellman with HKDF-SHA256 key derivation for forward-secret session establishment
- **ChaCha20-Poly1305 session cipher** - Authenticated encryption for all application data with automatic symmetric ratchet at 2^20 messages
- **Ed25519 host authentication** - Domain-separated timestamp signatures verified by the relay before pool creation
- **HMAC invitation tokens** - 256-bit tokens with HKDF derivation and constant-time comparison; one-time use, time-limited, host approval required
- **Server claiming** - One-time 256-bit QR code shown on the server console, or written to an owner-only file (never the log stream) when that output is being captured; per-IP rate-limited with progressive blocking and recovery key fallback
- **Isolated setup surface** - The claim page runs on its own listener (loopback by default), never on the health/metrics port. A 256-bit token is exchanged once for an `HttpOnly` session cookie and dropped from the URL, bad tokens lock the source address out, and the page stops serving the claim code an hour after startup
- **Host key integrity** - Identity key files use a v2 format with 4-byte magic (`STKY`), 32-byte seed, and 32-byte BLAKE2b-256 MAC; corruption or tampering is detected on load
- **Session tokens** - 32-byte server-issued tokens required for all privileged host operations and guest `Forward` frames (constant-time comparison)
- **Display name sanitization** - Control characters, newlines, and excessive length (>64 chars) stripped before logging or storage

### Anti-Abuse

- **Adaptive proof-of-work** - SHA-256 hashcash with difficulty that scales from 18-bit (~50ms) to 26-bit (~13s) based on request rate
- **Per-IP rate limiting** - Connection rate, message rate, and failed authentication tracking with IPv6 /48 normalization
- **Per-connection budget** - Bytes and messages per second for everyone, members of a pool included; a connection above it is slowed down first and closed if it keeps going, without the others noticing
- **Nothing kept for absent members** - A message goes to who is connected; what waits for a slow reader is limited in bytes
- **Progressive blocking** - A connection that fails to sign in five times is closed and its IP is blocked for a configurable duration (default 10 minutes). The host the server is bound to proves its key and is never locked out by what others do
- **Trusted proxy** - Behind a proxy, limits can count clients by the address the proxy states, taken from that proxy only
- **JSON depth bomb defense** - Recursive nesting in `SessionResumed` frames is structurally prevented by using flat `BufferedRelayedMessage` types
- **2 MiB message cap** - Oversized WebSocket messages are rejected before processing, and clients are told the limit when they enter a pool
- **Connection registry cleanup** - Connections are properly unregistered on disconnect, preventing `active_count` drift from blocking new connections

### Operations

- **Docker-first deployment** - Multi-stage build producing a minimal Debian image with no shell
- **Cloudflare Tunnel support** - Production deployment via `cloudflared` sidecar for TLS termination without managing certificates
- **Native TLS** - Optional `rustls` with SPKI SHA-256 pin verification for direct TLS termination
- **Recovery key** - One-time recovery key issued at claim time for server rebinding if the host device is lost
- **Graceful shutdown** - Signal handling with connection draining
- **Mutex poison recovery** - All `claim_state` mutex accesses recover from poison (via `PoisonError::into_inner`) instead of panicking, preventing a single thread panic from killing the server
- **`Arc<str>` broadcast** - Broadcast messages share one `Arc<str>` allocation across all recipients instead of cloning per-peer, reducing allocation pressure for large pools

### Observability

- **Structured logging** - JSON or pretty output via `tracing` with per-crate filter directives
- **Prometheus metrics** - Connection counts, pool counts, message rates exposed on a dedicated metrics port
- **Health endpoint** - JSON health status with built-in Docker `HEALTHCHECK`

## Architecture

```mermaid
graph TD
    subgraph Workspace["StealthRelay Workspace"]
        Server["stealthos-server\nCLI binary, TOML config loading\nWebSocket message handler\nserver claiming, join approval routing"]
        Core["stealthos-core\nPool registry, peer routing\ninvitation lifecycle, rate limiting\nserver frame types"]
        Crypto["stealthos-crypto\nEd25519 identity, X25519 key exchange\nChaCha20-Poly1305, HKDF\nPoW challenge/verify"]
        Transport["stealthos-transport\nWebSocket listener, connection actors\nbackpressure, rustls TLS termination\nconnection registry"]
        Observability["stealthos-observability\nStructured logging via tracing\nPrometheus metrics exporter\nhealth/readiness HTTP endpoints"]

        Server --> Core
        Core --> Crypto
        Crypto --> Transport
        Transport --> Observability
    end
```

## Security

Security is not bolted on - it is structural. Every layer enforces its own guarantees.

### Server Authentication (Ed25519)

The host authenticates to the relay by signing `pool_id || timestamp || nonce` with a Keychain-stored Ed25519 private key. The relay verifies the signature against the bound host public key before creating a pool. On each new WebSocket connection, the server issues a per-connection nonce via an `auth_challenge` frame. The host must include this nonce in the signed transcript, binding the authentication to that specific connection. Timestamps are checked within a 30-second skew window. Clients that omit the nonce or provide a mismatched nonce are rejected.

### Invitation Tokens

Invitation tokens are 256-bit secrets derived via HKDF. The relay stores only the HMAC commitment - never the raw token. Tokens are:

- **One-time use** (or configurable `max_uses`)
- **Time-limited** (configurable `expires_in_secs`)
- **Host-approved** - the relay forwards join requests to the host for explicit approval
- **Ed25519-signed** - invitation URLs include a signature binding the token to the server address and pool ID

### Proof-of-Work

Joining peers must solve a SHA-256 hashcash challenge before their request is forwarded to the host. Difficulty scales adaptively:

| Requests/min | Difficulty | Expected Hashes | Solve Time |
|--------------|------------|-----------------|------------|
| 0-50         | 18 bits    | ~262k           | ~50ms      |
| 51-200       | 22 bits    | ~4M             | ~800ms     |
| 201+         | 26 bits    | ~67M            | ~13s       |

Challenges include a timestamp to prevent pre-computation and are verified within a time window.

### Rate Limiting

| Limit | Default | Scope |
|-------|---------|-------|
| Connection rate | 30/min | Per-IP (IPv6 /48 normalized) |
| Message rate | 60/sec | Per-connection |
| Failed auth | 5 attempts | Per-connection, then closed; per-IP, then blocked. The bound host is exempt from the block once it signs in with its key |
| Block duration | 10 min | Per-IP |

### Session Tokens

After successful `HostAuth`, the server issues a 32-byte session token for the host. All privileged host operations require this token:

- `CreateInvitation`
- `RevokeInvitation`
- `JoinApproval`
- `KickPeer`
- `ClosePool`
- Host-originated `Forward`

Guest peers also receive a session token at join-approval time. The server stores each guest's token and validates it on every `Forward` frame. All token comparisons use constant-time equality (`subtle::ConstantTimeEq`) to prevent timing side-channels.

### Noise NK Handshake

The handshake follows the Noise NK pattern where the client knows the server's static X25519 public key (obtained via invitation or out-of-band):

```mermaid
sequenceDiagram
    participant Client
    participant Server

    Note over Client: Generate ephemeral X25519 keypair
    Note over Client: shared_es = X25519(client_ephemeral_sk, server_static_pk)
    Client->>Server: client_ephemeral_pk, client_ed25519_pk, timestamp, signature

    Note over Server: Generate ephemeral X25519 keypair
    Note over Server: shared_ee = X25519(server_ephemeral_sk, client_ephemeral_pk)
    Server->>Client: server_ephemeral_pk, timestamp, signature

    Note over Client,Server: ikm = shared_es || shared_ee
    Note over Client,Server: session_keys = HKDF-SHA256(ikm, salt, info, 96)
```

This provides forward secrecy via ephemeral keys, server authentication via the static key (NK pattern), and client authentication via Ed25519 signature over the handshake transcript. All ephemeral secrets are zeroized after key derivation.

### Display Name Sanitization

All display names received from clients are sanitized before logging or storage: control characters and newlines are stripped, and length is truncated to 64 characters. This prevents log injection and terminal escape attacks.

### What the Relay Can and Cannot See

| Data | Visible to Relay? | Notes |
|------|-------------------|-------|
| Connected peer IDs | Yes | Required for routing |
| Peer IP addresses | Yes | Required for TCP connections |
| Message routing metadata | Yes | Who sends to whom, when, message type |
| Message sizes and timing | Yes | Inherent in transport |
| Pool membership | Yes | Required for pool management |
| **Message content** | **No** | E2E encrypted (ChaCha20-Poly1305) |
| **Chat text** | **No** | Inside encrypted payload |
| **Game moves** | **No** | Inside encrypted payload |
| **Shared files** | **No** | Inside encrypted payload |
| **Pool codes** | **No** | Only HMAC commitments stored |
| **Invitation secrets** | **No** | Only HMAC commitments stored |

### Container Hardening

- Non-root user (`stealthos`)
- Read-only filesystem
- All Linux capabilities dropped (`--cap-drop ALL`)
- No shell in the image
- `no-new-privileges` security option
- 256 MB memory limit
- tmpfs for `/tmp` with `noexec,nosuid`

## Deployment

### Native Install (Recommended)

The fastest way to self-host on your own hardware - a laptop, desktop, or single-board computer like a Raspberry Pi.

**Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/Olib-AI/StealthRelay/main/scripts/install.sh | bash
```

**Windows (PowerShell as Administrator):**

```powershell
irm https://raw.githubusercontent.com/Olib-AI/StealthRelay/main/scripts/install.ps1 | iex
```

The installer:
- Downloads the correct binary for your OS and architecture (amd64 / arm64)
- Compares the download with the SHA256 list published on the same release page. This catches a broken download. The list is not signed, so it is no protection if someone else takes over the release page (container images are signed with cosign)
- Creates a system service (systemd on Linux, launchd on macOS, Windows Service)
- Opens the setup page in your browser for one-click claiming
- Linux and macOS: sets up a weekly update, see [Updates](#updates)

Supported platforms: Ubuntu, Debian, Fedora, RHEL, Arch, Alpine, Raspberry Pi OS, macOS (Intel & Apple Silicon), Windows 10/11.

| Option | Description |
|--------|-------------|
| `--version v1.0.0` | Install a specific version |
| `--update` | Update binary, preserve keys and config |
| `--uninstall` | Remove everything (prompts before deleting keys) |
| `--no-service` | Don't create a system service |
| `--no-browser` | Don't auto-open the browser |
| `--no-tunnel` | Turn the relay tunnel exit off (on by default) |
| `--no-auto-update` | Don't set up the weekly update (Linux / macOS) |

#### Updates

**The installed relay updates itself.** Once a week it asks GitHub for the latest release. If there is a new one, it downloads and checks it, puts it in place and restarts. A restart ends every open pool, because pools live in memory only: members have to be invited and approved again. Without a new release nothing is stopped, and if the new version doesn't come up, the relay goes back to the one before.

The job runs [`install.sh`](scripts/install.sh) from the `main` branch of this repository with `--update`, as root on Linux. If you would rather decide yourself, install with `--no-auto-update`, or turn the job off later and update by hand:

```bash
# Linux
sudo systemctl disable --now stealth-relay-update.timer

# macOS (installed as root: sudo, and /Library/LaunchDaemons)
launchctl unload -w ~/Library/LaunchAgents/ai.olib.stealth-relay.update.plist

# Update by hand
curl -fsSL https://raw.githubusercontent.com/Olib-AI/StealthRelay/main/scripts/install.sh | bash -s -- --update
```

A Mac where `sudo` asks for a password can only be updated by hand, since the job has nobody to ask; the installer then leaves the job out. Windows has no job either: run the installer with `-Update`.

### One-Click Deploy

Deploy StealthRelay to your preferred cloud provider:

| Provider | Deploy | Notes |
|----------|--------|-------|
| **Railway** | [![Deploy on Railway](https://railway.com/button.svg)](https://railway.com/template?referralCode=olib&template=https://github.com/Olib-AI/StealthRelay) | Persistent volume for keys, WebSocket native |
| **Render** | [![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/Olib-AI/StealthRelay) | Free tier available, persistent disk |
| **DigitalOcean** | [![Deploy to DO](https://www.deploytodo.com/do-btn-blue.svg)](https://cloud.digitalocean.com/apps/new?repo=https://github.com/Olib-AI/StealthRelay/tree/main) | App Platform, auto-deploy on push |
| **Fly.io** | `fly launch --copy-config` | Global edge, persistent volume |

All providers terminate TLS at the edge - no certificate management needed.

### Docker Compose

The recommended self-hosted deployment method:

```bash
docker compose -f docker/docker-compose.yml up -d
docker compose -f docker/docker-compose.yml logs -f stealth-relay
```

This provides:
- Persistent key volume (`stealth-keys`)
- Read-only config bind-mount
- Security hardening (read-only FS, no capabilities, no new privileges)
- Resource limits (256 MB memory, 2 CPUs)
- Health checks every 30 seconds
- Log rotation (10 MB max, 3 files)

### Cloudflare Tunnel

For internet access without opening ports or managing TLS certificates:

```bash
# 1. Create a tunnel at https://one.dash.cloudflare.com → Networks → Tunnels
# 2. Set CLOUDFLARED_TOKEN in docker/.env
# 3. Deploy with the overlay compose file

docker compose -f docker/docker-compose.yml \
               -f docker/docker-compose.cloudflared.yml up -d
```

The overlay removes the public WebSocket port binding - all traffic flows through the tunnel. Your relay will be available at `wss://your-tunnel-hostname`. As the tunnel's service enter `http://stealth-relay:9090`.

The overlay also gives `cloudflared` a fixed address on a network of its own and names it as the [trusted proxy](#behind-a-proxy), so that limits count people and not the tunnel. If `10.213.77.0/29` is taken, set `STEALTH_TUNNEL_NET` in `docker/.env`.

### Behind a Proxy

Behind a proxy every connection reaches the relay from the proxy's address, so the limits per IP count everybody as one. Someone who fails to sign in five times then stops everybody from claiming or recovering the server for ten minutes, and someone who floods it from outside a pool stops others from joining. Members inside a pool and the host the server is bound to are not affected. (Wrong claim codes are also counted for the server as a whole: after three, nobody can claim it for ten minutes, proxy or not.)

To count clients again, name the proxy's address and the header in which it states the client's:

```toml
[trusted_proxy]
addresses = ["127.0.0.1"]     # as the relay sees it; single addresses or CIDR
header = "CF-Connecting-IP"
```

or set `STEALTH_TRUSTED_PROXY__ADDRESSES` (comma-separated) and `STEALTH_TRUSTED_PROXY__HEADER`. It is off by default. The header is ignored from any other address, because everybody can send one. If the header holds several addresses, the last one counts. The log keeps showing the proxy's address, not the client's.

**Only name addresses that nobody but the proxy can connect from.** Whoever can connect from them chooses the address the limits see.

| Where | Header | Address to trust |
|-------|--------|------------------|
| Docker with the Cloudflare Tunnel overlay | `CF-Connecting-IP` | Already set |
| `cloudflared` on the same machine | `CF-Connecting-IP` | `127.0.0.1`, and `::1` if it connects there |
| nginx, Caddy, Traefik | The one you make it set itself, such as `X-Real-IP` | The proxy's own |
| Fly.io | [`Fly-Client-IP`](https://fly.io/docs/networking/request-headers/) | Not documented by Fly |
| Railway | [`X-Real-IP`](https://docs.railway.com/networking/public-networking/specs-and-limits) | Not documented by Railway |
| DigitalOcean App Platform | `do-connecting-ip` | Not documented by DigitalOcean |
| Render | Not documented by Render | Not documented by Render |

The templates for the last four leave the setting off, since a guess could trust strangers. The address a connection comes from is the `remote_addr` in the relay's log; if you name it, check that it stays the same and that others cannot connect from it.

### Native TLS

For direct TLS termination without Cloudflare, configure `rustls` with your certificate and key files. ConnectionPool clients support SPKI SHA-256 pin verification via a custom `URLSessionDelegate` for certificate pinning.

### Environment Variables

All configuration values can be overridden with environment variables using the `STEALTH_` prefix and double-underscore nesting:

| Environment Variable | Compose Variable | Description |
|---------------------|-----------------|-------------|
| `STEALTH_SERVER__WS_BIND` | - | WebSocket bind address |
| `STEALTH_SERVER__METRICS_BIND` | - | Metrics bind address |
| `STEALTH_LOGGING__LEVEL` | `STEALTH_LOG_LEVEL` | Log filter directive |
| `STEALTH_LOGGING__FORMAT` | `STEALTH_LOG_FORMAT` | Output format (`json` or `pretty`) |
| `STEALTH_CRYPTO__KEY_DIR` | - | Host identity key directory |
| `STEALTH_TRUSTED_PROXY__ADDRESSES` | - | Addresses of a [proxy in front of the relay](#behind-a-proxy), comma-separated |
| `STEALTH_TRUSTED_PROXY__HEADER` | - | Header in which that proxy states the client's address |
| `STEALTH_TUNNEL__ENABLED` | - | Enable/disable the VPN-like tunnel-exit gateway (default `true`) |
| - | `STEALTH_WS_PORT` | Host-side WebSocket port mapping |
| - | `STEALTH_METRICS_PORT` | Host-side metrics port mapping |
| - | `CLOUDFLARED_TOKEN` | Cloudflare Tunnel token |
| - | `STEALTH_TUNNEL_NET` | First three numbers of the network between `cloudflared` and the relay (default `10.213.77`) |

## Configuration

Config precedence: **environment variables** (`STEALTH_` prefix) > **TOML file** > **defaults**.

See [`config/default.toml`](config/default.toml) for the annotated configuration file.

### Server

| Setting | Default | Description |
|---------|---------|-------------|
| `server.ws_bind` | `0.0.0.0:9090` | Address the WebSocket listener binds to |
| `server.metrics_bind` | `127.0.0.1:9091` | Address for the internal health/metrics HTTP endpoint |
| `server.setup_bind` | `127.0.0.1:9092` | Address for the setup/claim page. Kept off the metrics listener because this page hands out server ownership. Setting it equal to `metrics_bind` merges the two |
| `server.setup_window_secs` | `3600` | Seconds after startup during which the setup page serves the claim code. `0` disables the expiry |
| `server.print_claim_code_to_log` | `false` | Print the claim code to stderr even when stderr is not a terminal. Off by default: the code stays valid until the server is claimed, so a captured log holds a live credential. Use `stealth-relay claim-code` instead |
| `server.max_connections` | `500` | Maximum number of concurrent WebSocket connections |
| `server.max_message_size` | `2097152` | Maximum size of a single WebSocket message in bytes (2 MiB). A connection that sends more is closed, so a lower value stops photos and files. Installers up to 0.6.2 wrote `65536`; `--update` corrects that line if it was never changed |
| `server.idle_timeout` | `600` | Seconds of inactivity before a connection is closed (10 min) |
| `server.handshake_timeout` | `10` | Seconds allowed for a client to complete the WebSocket handshake |

### Pool

| Setting | Default | Description |
|---------|---------|-------------|
| `pool.max_pools` | `100` | Maximum number of active pools on this relay |
| `pool.max_pool_size` | `16` | Maximum peers allowed in a single pool |
| `pool.pool_idle_timeout` | `300` | No longer used, and accepted so that existing configs load. A pool lasts as long as its host is connected |

### Crypto

| Setting | Default | Description |
|---------|---------|-------------|
| `crypto.key_dir` | `/var/stealth-relay/keys` | Directory for host identity key files (Ed25519 seed + X25519 static key) |
| `crypto.auto_generate_keys` | `true` | Automatically generate a host keypair on first start if none exists |

### Logging

| Setting | Default | Description |
|---------|---------|-------------|
| `logging.level` | `info` | Tracing filter directive (e.g., `info`, `stealthos_server=debug`, `stealthos_server=trace,tower=warn`) |
| `logging.format` | `json` | Output format: `json` for production (log aggregators), `pretty` for development |

### Rate Limiting

| Setting | Default | Description |
|---------|---------|-------------|
| `rate_limit.connections_per_minute` | `30` | Maximum new connections per IP per minute |
| `rate_limit.messages_per_second` | `500` | Maximum messages per second from one IP outside a pool: claiming, signing in, asking to join |
| `rate_limit.connection_messages_per_second` | `3000` | Messages per second one connection may send, members of a pool included. Whoever sends more is read more slowly, and disconnected after going over for 30 seconds; nobody else is affected. The tunnel gets eight times as much and is only slowed. `0` for no limit |
| `rate_limit.connection_bytes_per_second` | `8388608` | The same in bytes (8 MiB). A video call with 15 others takes about 2.5 MB |
| `rate_limit.max_failed_auth` | `5` | Failed attempts to sign in, claim or recover after which a connection is closed, and an IP is blocked for a while |
| `rate_limit.block_duration_secs` | `600` | Duration in seconds an IP stays blocked after exceeding limits (10 min) |

### Trusted Proxy

| Setting | Default | Description |
|---------|---------|-------------|
| `trusted_proxy.addresses` | `[]` | Addresses the [proxy in front of the relay](#behind-a-proxy) connects from, single or as CIDR |
| `trusted_proxy.header` | empty | Header in which it states the client's address. Both have to be set, or neither |

### Tunnel Exit (VPN-like)

On by default. The relay opens TCP/UDP sockets to internet destinations on behalf of authenticated pool members and bridges bytes back over their existing WebSocket. Permission is two-level: the gateway switch here (on unless the admin turns it off), then each pool host opts in for *their* members via the in-app `Allow Members to Use Relay Exit` toggle (the pool host themselves can always use the relay once `enabled = true` - they don't need to grant themselves permission).

| Setting | Default | Description |
|---------|---------|-------------|
| `tunnel.enabled` | `true` | Master switch. When `false`, every `tunnel_*` frame is rejected with `policy_denied`. Toggle via TOML or `STEALTH_TUNNEL__ENABLED=false` |
| `tunnel.max_streams_per_connection` | `64` | Per-WebSocket cap on concurrent tunnel streams |
| `tunnel.max_streams_global` | `4096` | Server-wide cap |
| `tunnel.connect_timeout_secs` | `15` | Per-stream upstream connect timeout |
| `tunnel.idle_stream_timeout_secs` | `120` | Idle-stream eviction |
| `tunnel.max_payload_bytes` | `32768` | Max binary `tunnel_data` payload per frame (the header adds 9 bytes, and both have to fit in `server.max_message_size`) |
| `tunnel.initial_receive_window` | `262144` | Bytes the relay buffers per stream before back-pressuring upstream reads |
| `tunnel.window_update_threshold` | `65536` | Bytes consumed before emitting an upstream `tunnel_window_update` |
| `tunnel.denied_destination_ports` | `[25, 465, 587, 6667]` | Hard-blocked ports (SMTP / IRC by default) |
| `tunnel.allowed_destination_cidrs` | `[]` | If non-empty, only resolved IPs in this set are allowed |
| `tunnel.denied_destination_cidrs` | RFC1918, loopback, link-local, CGNAT, multicast/reserved, IPv6 ULA/link-local, and the IPv4-in-IPv6 transition prefixes - see `config/default.toml` | Default-deny on special-use space so the relay can't be turned into an SSRF gadget |

**Destination policy:** the CIDR check runs on the *resolved* IP, not the hostname, so DNS rebinding buys nothing. Addresses are canonicalized before the check and dialled in the canonicalized form, and deny entries are matched against every spelling that reaches the same host - an IPv4 entry such as `10.0.0.0/8` also blocks `::ffff:10.0.0.1`, `::10.0.0.1`, `2002:0a00:0001::` and `64:ff9b::10.0.0.1`. Allowlist entries match exact identities only, so an unrecognised spelling fails closed rather than inheriting an allowance. DNS answers are filtered by the same policy, so the resolver cannot be used to map the network behind the relay.

**Authorization gates (in order):**

1. `tunnel.enabled = true` (server-wide).
2. Connection has completed `host_auth_success` (host) **or** `join_accepted` (guest).
3. For **guests** only: the pool host has set `pool.tunnel_exit_enabled = true` via `update_pool_config`. The pool **host** bypasses this gate - they can use the relay for their own traffic regardless.

Failures at any gate respond with `tunnel_close { reason: policy_denied }` (or a `tunnel_dns_response` with `policy_denied` for DNS).

**Wire format (data path is binary, control plane is JSON):**

- Control plane (JSON text frames): `tunnel_open`, `tunnel_close`, `tunnel_window_update`, `tunnel_dns_query`, `tunnel_dns_response`, `tunnel_error`.
- Hot path (binary WS frames, big-endian, parseable without allocation):
  - `TUNNEL_DATA`: `[0x01][stream_id u32][sequence u32][payload]`
  - `TUNNEL_UDP`: `[0x02][stream_id u32][datagram]`
- Reserved: `0x00` (framing-error sentinel) and `0x80..=0xFF` are rejected.
- Binary-frame-before-auth → WebSocket close `1008 policy violation`.

**What the relay can and cannot see:**

- Sees: destination hostname/port, byte counts, timing, source peer ID.
- Does **not** see: the contents of TLS-encrypted streams (e.g. HTTPS payloads). For plain HTTP the relay sees the bytes - but this is *your* relay.

## API Reference

### Client → Server Frames

All frames are JSON-encoded with an internally-tagged `frame_type` discriminator.

| Frame | Fields | Description |
|-------|--------|-------------|
| `host_auth` | `host_public_key`, `timestamp`, `signature`, `pool_id`, `nonce`, `server_url?`, `display_name?` | Authenticate as the pool host with Ed25519 signature (nonce from `auth_challenge`) |
| `join_request` | `token_id`, `proof`, `timestamp`, `nonce`, `client_public_key`, `display_name`, `pow_solution?` | Request to join a pool with an invitation token |
| `forward` | `data`, `target_peer_ids?`, `sequence`, `session_token?` | Forward opaque E2E encrypted data to peer(s) |
| `create_invitation` | `max_uses`, `expires_in_secs`, `session_token?` | Host creates an invitation token |
| `revoke_invitation` | `token_id`, `session_token?` | Host revokes an existing invitation |
| `join_approval` | `client_public_key`, `approved`, `reason?`, `session_token?` | Host approves or rejects a pending join request |
| `kick_peer` | `peer_id`, `reason`, `session_token?` | Host kicks a peer from the pool |
| `close_pool` | `session_token?` | Host closes the pool |
| `handshake_init` | `client_ephemeral_pk`, `client_identity_pk`, `timestamp`, `signature` | Noise NK handshake step 1 |
| `claim_server` | `claim_secret`, `host_public_key`, `display_name` | Claim an unclaimed server |
| `reclaim_server` | `recovery_key`, `new_host_public_key`, `display_name` | Reclaim a server using the recovery key |
| `ack` | `sequence` | Acknowledge receipt of a sequence number (accepted, no effect) |
| `heartbeat_ping` | `timestamp` | Client heartbeat |
| `update_pool_config` | `tunnel_exit_enabled?`, `session_token` | Host toggles per-pool member-tunnel approval |
| `tunnel_open` | `stream_id`, `destination`, `network`, `initial_window` | Open a tunnel stream to an internet destination |
| `tunnel_close` | `stream_id`, `reason` | Close a tunnel stream |
| `tunnel_window_update` | `stream_id`, `additional_credit` | Grant additional inbound bytes credit |
| `tunnel_dns_query` | `query_id`, `name`, `type` | Resolve a hostname through the relay |

### Server → Client Frames

| Frame | Fields | Description |
|-------|--------|-------------|
| `auth_challenge` | `nonce` | Server-issued per-connection nonce for HostAuth replay protection |
| `server_hello` | `server_ephemeral_pk`, `server_identity_pk`, `pow_challenge?`, `timestamp`, `signature` | Noise NK handshake step 2 with optional PoW challenge |
| `host_auth_success` | `pool_id`, `session_token`, `max_message_size?` | Pool created, session token issued. `max_message_size` is `server.max_message_size` in bytes; relays up to 0.6.2 leave it out |
| `join_accepted` | `session_token`, `peer_id`, `peers[]`, `pool_info`, `max_message_size?` | Join approved with current pool state |
| `join_rejected` | `reason` | Join request denied |
| `join_request_for_host` | `client_public_key`, `token_id`, `proof`, `timestamp`, `nonce`, `display_name` | Forwarded join request for host approval |
| `invitation_created` | `token_id`, `url`, `expires_at` | Invitation token generated |
| `peer_joined` | `peer` | A new peer joined the pool |
| `peer_left` | `peer_id`, `reason` | A peer left the pool |
| `relayed` | `data`, `from_peer_id`, `sequence` | Relayed E2E encrypted data from another peer |
| `session_resumed` | `missed_messages[]`, `last_acked_sequence` | Not sent by this relay: it keeps no messages for members who are away |
| `claim_success` | `server_fingerprint`, `message`, `recovery_key` | Server claimed successfully |
| `claim_rejected` | `reason` | Claim attempt rejected |
| `error` | `code`, `message` | Error response |
| `kicked` | `reason` | Server-initiated kick |
| `heartbeat_pong` | `timestamp`, `server_time` | Server heartbeat response |
| `pool_config_updated` | `tunnel_exit_enabled`, `updated_by_host` | Per-pool config change broadcast to all members |
| `tunnel_close` | `stream_id`, `reason` | Stream closed by relay |
| `tunnel_window_update` | `stream_id`, `additional_credit` | Outbound credit grant |
| `tunnel_dns_response` | `query_id`, `answers?`, `error?` | Result of a `tunnel_dns_query` |
| `tunnel_error` | `stream_id?`, `code`, `message` | Tunnel-scoped error |

### Error Codes

| Code | Meaning |
|------|---------|
| `400` | Bad request - malformed frame, invalid parameters, or missing required fields |
| `401` | Unauthorized - invalid signature, expired timestamp, or invalid session token |
| `403` | Forbidden - server already claimed, peer not authorized, or operation not permitted |
| `404` | Not found - pool or invitation does not exist |
| `428` | Precondition required - server is unclaimed, send `claim_server` first |
| `429` | Rate limited - too many requests, retry after backoff |
| `503` | Service unavailable - max pools reached, pool full, or server is shutting down |

### HTTP Endpoints

| Endpoint | Port | Description |
|----------|------|-------------|
| `ws://host:9090/` | 9090 | WebSocket relay (client connections). StealthOS needs TLS in front of it (`wss://`) |
| `GET /health` | 9091 | JSON health status |
| `GET /metrics` | 9091 | Prometheus metrics |
| `GET /setup` | 9092 | Claim page (token or session required, time-boxed) |
| `GET /setup/status` | 9092 | Claim status poll (same credential as `/setup`) |

### CLI

| Command | Description |
|---------|-------------|
| `stealth-relay serve --config <path>` | Start the relay |
| `stealth-relay claim-code --config <path>` | Print the claim code of an unclaimed server |
| `stealth-relay healthcheck --url <url>` | Probe a running server (exit 0 when healthy) |
| `stealth-relay generate-identity --output <dir>` | Generate a host identity keypair |
| `stealth-relay version` | Print version information |

## Project Structure

```
StealthRelay/
├── Cargo.toml                         # Workspace manifest (Rust 2024 edition)
├── Cargo.lock
├── Cross.toml                         # Cross-compilation config for CI binaries
├── Dockerfile                         # Multi-stage build (Debian bookworm)
├── config/
│   └── default.toml                   # Annotated default configuration
├── docker/
│   ├── docker-compose.yml             # Base deployment
│   └── docker-compose.cloudflared.yml # Cloudflare Tunnel overlay
├── crates/
│   ├── stealthos-server/              # CLI, config, handler, claim flow
│   │   ├── src/
│   │   │   ├── main.rs                # clap CLI, tokio runtime, signal handling
│   │   │   ├── app.rs                 # AppState shared across connections
│   │   │   ├── config.rs              # TOML + env config loading
│   │   │   ├── handler.rs             # WebSocket message dispatch
│   │   │   ├── claim.rs               # Server claim/reclaim logic
│   │   │   └── setup.rs              # Token-protected setup page with QR code
│   │   └── tests/
│   │       └── integration.rs         # Integration tests
│   ├── stealthos-core/                # Pool registry, routing, types
│   │   └── src/
│   │       ├── server_frame.rs        # All client/server frame types
│   │       ├── pool_registry.rs       # Pool lifecycle management
│   │       ├── pool.rs                # Single pool state
│   │       ├── router.rs              # Message routing
│   │       ├── ratelimit.rs           # Per-IP and per-connection rate limiting
│   │       ├── message.rs             # Message types
│   │       ├── types.rs               # PeerId, PoolId type aliases
│   │       └── error.rs               # PoolError, RateLimitError
│   ├── stealthos-crypto/              # Cryptographic primitives
│   │   └── src/
│   │       ├── identity.rs            # Ed25519 host identity
│   │       ├── peer_identity.rs       # Peer identity verification
│   │       ├── handshake.rs           # Noise NK key exchange
│   │       ├── envelope.rs            # Encrypted envelope handling
│   │       ├── invitation.rs          # Invitation token HKDF/HMAC
│   │       ├── pow.rs                 # Proof-of-work challenge/verify
│   │       └── error.rs               # CryptoError types
│   ├── stealthos-transport/           # WebSocket server, TLS
│   │   └── src/
│   │       ├── server.rs              # Transport server
│   │       ├── listener.rs            # TCP/TLS listener
│   │       ├── connection.rs          # WebSocket connection actor
│   │       ├── connection_registry.rs # Connection tracking
│   │       ├── config.rs              # Transport configuration
│   │       ├── types.rs               # Transport types
│   │       └── error.rs               # Transport errors
│   └── stealthos-observability/       # Logging, metrics, health
│       └── src/
│           ├── logging.rs             # tracing + tracing-subscriber setup
│           ├── metrics.rs             # Prometheus metrics exporter
│           └── health.rs              # /health and /metrics HTTP handlers
└── scripts/
    ├── install.sh                     # Linux/macOS installer (bash)
    ├── install.ps1                    # Windows installer (PowerShell)
    ├── test-install.sh, .ps1          # Installer tests, nothing is installed
    └── e2e-test.sh                    # End-to-end test runner
```

## Development

```bash
# Build the workspace
cargo build --workspace

# Run all tests (166 unit tests)
cargo test --workspace

# Lint
cargo clippy --workspace --all-targets -- -D warnings

# Format check
cargo fmt --all -- --check

# Run locally with pretty logging
STEALTH_CRYPTO__KEY_DIR=/tmp/stealth-keys \
STEALTH_LOGGING__FORMAT=pretty \
cargo run -p stealthos-server -- serve

# E2E test against a running server
./scripts/e2e-test.sh ws://localhost:9090

# Docker build
docker build -t stealth-relay .
```

## Web Client

A React web app lets friends without StealthOS or an iPhone join a protected pool from a current browser, with no app to install. It runs the same E2E protocol as the app. It needs WebCrypto with Ed25519 and X25519, and says so in a browser without them. It has been run against the app in Chrome and in WebKit (the engine of Safari, through Playwright). Firefox has not been run. A pool the host hasn't protected, because someone in it is on StealthOS 1.4 or older, is refused: nothing is sent or received.

**Hosted version:** [web.stealthos.app](https://web.stealthos.app) - paste an invitation link and join instantly.

**Self-host with Docker:**

```bash
docker run -d -p 8080:80 ghcr.io/olib-ai/stealth-relay-web:latest
```

**Or build from source:**

```bash
cd web-client
npm install
npm run build
# Serve web-client/dist/ with any static hosting (Nginx, Caddy, Vercel, etc.)
```

Supports group and private chat, voice messages, image sharing, reactions and polls. Calls and games aren't available on the web yet: an incoming game invitation or call is declined, and the person on the web is told why.

## Recovery

If you lose access to your device:

1. Enter the **recovery key** (shown once at claim time) in the app
2. The server rebinds to your new device's key
3. A **new recovery key** is issued (the old one is invalidated)

If you lose the recovery key too, you must redeploy with a fresh key volume:

```bash
docker volume rm stealth-relay-keys
docker restart stealth-relay
```

## Requirements

- **Docker 24+** and **Compose v2.4+** (for deployment)
- **Rust 1.87+** with 2024 edition support (for building from source)
- **Platforms**: amd64, arm64

## License

MIT License

Copyright (c) 2025 Olib AI

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Credits

- [Olib AI](https://www.olib.ai) - Project maintainer and [StealthOS](https://www.stealthos.app) developer
- [ConnectionPool](https://github.com/Olib-AI/ConnectionPool) - Swift P2P mesh networking client library
- [PoolChat](https://github.com/Olib-AI/PoolChat) - End-to-end encrypted chat built on ConnectionPool

## Contributing

Contributions are welcome! Please ensure:

1. All code compiles with `#![forbid(unsafe_code)]`
2. `cargo clippy --workspace --all-targets -- -D warnings` passes with no warnings
3. `cargo fmt --all -- --check` produces no diffs
4. All public APIs are documented with `///` doc comments
5. New features include unit tests
6. No new dependencies without discussion in an issue first

## Security

If you discover a security vulnerability, please report it privately to [security@olib.ai](mailto:security@olib.ai) rather than opening a public issue.

### Acknowledgements

Thanks to the researchers who have reported issues in StealthRelay:

- **Eduardo Camarillo, Security Researcher** - IPv4-mapped IPv6 bypass of the tunnel-exit CIDR policy, and exposure of the claim page on the health/metrics listener. Both fixed in 0.5.3.
