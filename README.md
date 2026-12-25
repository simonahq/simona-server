<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.png">
    <img alt="Simona Server" src="assets/banner-dark.png" height="72">
  </picture>

  <p>Encrypted API backend, CLI, and optional web console for managing accounts, invites, products, and client releases.</p>
</div>

## Overview

- **Encrypted SQLite storage**: AES-256-GCM at rest (`ring`), PBKDF2-HMAC-SHA256 (600,000 iterations) passwords, WAL mode, and a 64 MiB streaming chunk cache.
- **Unified CLI & web panel**: administrative mutations share a single execution path (`Service::exec_admin`); the panel can be disabled at runtime (`--no-panel`) or compile time (`--no-default-features`).
- **Modular frontend** (`panel/`): separated into `helpers/` (shared tokens, icons, API client), `admin/` (web console), and `user/` (read-only HMAC-authenticated account summary at `/u/<nick>/<token>`).
- **Security by default**: Ed25519 response signing, per-IP rate limiting, HWID binding, single active session per user, strict CSP, and optional secret panel path (`/_p/<secret>/`).
- **Deployment tooling** (`./vps` + `ops/`): modular Python CLI supporting static `musl`, local, and rootless `podman` builds with automatic Caddy TLS setup.

## Quick Start

```sh
# Initialize encrypted state (reads owner password from stdin)
cargo run --release -- init admin

# Start server (API + web panel)
cargo run --release -- serve

# Headless API-only mode
cargo run --release --no-default-features -- serve
```

## Deploy

Copy `server.toml.example` to `server.toml`, fill in your host details, and run:

```sh
./vps deploy
./vps update
./vps status
```

## Test

```sh
cargo test
```
