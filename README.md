# PackRelay

[![Build, Test & Release](https://github.com/nkhoonphol-cell/packrelay/actions/workflows/build.yml/badge.svg)](https://github.com/nkhoonphol-cell/packrelay/actions/workflows/build.yml)
[![Latest Release](https://img.shields.io/github/v/release/nkhoonphol-cell/packrelay)](https://github.com/nkhoonphol-cell/packrelay/releases)
[![License: LGPL-3.0-only](https://img.shields.io/badge/License-LGPL--3.0--only-blue.svg)](LICENSE)
[![Minecraft](https://img.shields.io/badge/Minecraft-1.20.1%20%7C%201.20.4%20%7C%201.21.1-brightgreen)](https://github.com/nkhoonphol-cell/packrelay/releases)
[![Loader: Fabric](https://img.shields.io/badge/Loader-Fabric-dbd0b4)](https://fabricmc.net/)

Consent-first server pack delivery and named mod removal for **Minecraft 1.20–1.20.1, 1.20.3–1.20.4, and 1.21–1.21.1 (Fabric)**.

> **Download ready-to-play `.jar` builds** (plus `SHA256SUMS.txt` and build provenance attestations) from the **[Releases](https://github.com/nkhoonphol-cell/packrelay/releases)** page.

PackRelay delivers curated `mods`, `resourcepacks`, `resources`, `shaderpacks`, and `kubejs` files during Minecraft's encrypted login handshake, lets players review every change before downloading, and applies updates safely **after Minecraft closes** with automatic backups and crash rollback.

![PackRelay live consent screen showing Ed25519 fingerprint, Modrinth VERIFIED mod badge, UNVERIFIED CODE badge, and DATA badge](docs/images/preview-1.21.1-verified.png)

---

## Why PackRelay Is Built This Way (Security & Design Choices)

Installing mods from a server means placing executable code on a player's PC. PackRelay makes deliberate security trade-offs so players and server owners know **how** and **why** every layer works:

- **Zero Extra Ports:** Runs 100% inside Minecraft's encrypted `online-mode=true` login channel. No extra ports to forward, no raw-packet multiplexing on port `25565`, and full compatibility with standard Fabric hosts. Unencrypted connections are refused remotely (loopback `127.0.0.1` / `::1` only for local testing).
- **Consent-First & Zero Inventory Scanning:** Shows every added or removed file with clear trust badges (`[VERIFIED]`, `[DATA]`, `[UNVERIFIED CODE]`, `[REMOVE]`) and **never scans or uploads a player's local `mods/` list**. Players can toggle **Strict Mode** (`strict.verified_mods_only=true`) to block all unverified code.
- **Safe Post-Exit Installation (Manual Restart by Design):** Downloads are staged while Minecraft runs and applied by a standalone post-exit Java helper only after Minecraft fully closes. This prevents Windows file locks, keeps your launcher and Minecraft login session untouched, backs up every overwritten or removed file into `packrelay/backups/`, and supports crash rollback (`--recover`).
- **Ed25519 Signing + Modrinth CDN Verification:** Servers sign every offer with an Ed25519 key (`packrelay/server.key`), and clients pin keys per server address (`TOFU` — remembers the server's key after your first join) with a **MITM WARNING** on key changes. Verified mods download directly from `cdn.modrinth.com` over HTTPS without redirects, with full size, SHA-256, and SHA-512 verification—while admins can still deliver custom-patched mods with explicit player consent. *(Modrinth verification confirms a file matches a published Modrinth release hash, not that it has been audited malware-free; only approve deliveries from servers you trust.)*
- **Manual-First Server Publishing:** Only files placed in `packrelay/files/` are offered when you run `/packrelay publish`. PackRelay never scrapes your live server `mods/` folder automatically, so clients never auto-upgrade ahead of the server and custom server mods are never overwritten unexpectedly.
- **Small & Auditable (`~222 KB`, `LGPL-3.0-only`):** Compact open-source codebase that anyone can read and audit, under copyleft licensing so forks cannot silently strip safety checks.

---

## Requirements & Compatibility

| Build | Minecraft Versions | Fabric Loader | Java | Dependency |
| :--- | :--- | :--- | :---: | :--- |
| `packrelay-<ver>+1.20.1.jar` | `1.20` – `1.20.1` | `>= 0.15.11` | **Java 17** | Fabric API |
| `packrelay-<ver>+1.20.4.jar` | `1.20.3` – `1.20.4` | `>= 0.15.11` | **Java 17** | Fabric API |
| `packrelay-<ver>+1.21.1.jar` | `1.21` – `1.21.1` | `>= 0.16.0` | **Java 21** | Fabric API |

Install the matching `packrelay-<version>+<mc>.jar` on both the **server** and every player's **client**.

> **Loader Roadmap:** Currently built for **Fabric**. Support for **Forge (`1.20.1`)** and **NeoForge (`1.21.1`)** is planned for a future major release.

---

## How to Use

![PackRelay v1.0.0 complete Server to Client usage walkthrough](docs/images/packrelay-how-to-use.gif)

### For Server Owners

#### 1. First-Time Setup
1. Place the matching `packrelay-<version>+<mc>.jar` and **Fabric API** into the server's `mods/` folder.
2. Start the server once. PackRelay automatically creates:
   - `config/packrelay-server.properties` — server configuration
   - `packrelay/files/` — staging folders for files you want to distribute
   - `packrelay/server.key` — your server's private Ed25519 signing key *(keep private and back up safely)*

#### 2. Add Files to Distribute
Copy only the **client-side** files you want players to receive into `packrelay/files/`:

```text
packrelay/files/
├── mods/           # .jar files only (server-only mods & PackRelay are auto-excluded)
├── resourcepacks/
├── resources/
├── shaderpacks/
└── kubejs/
```

> PackRelay never reads your server's live `mods/` folder automatically — only files placed inside `packrelay/files/` are offered to players.

#### 3. Publish and Share Your Fingerprint
1. *(Optional)* Edit `pack.name` and `pack.notes` in `config/packrelay-server.properties` (keep `pack.id` unchanged across updates).
2. Run `/packrelay publish` in the server console (or in-game as OP level 4).
3. Run `/packrelay status` to verify the active revision and copy your server's **Ed25519 key fingerprint**. Share that fingerprint on your Discord or website so players can verify it on their first join.

#### 4. Updating Your Pack or Removing Old Mods
- **Add or update files**: Replace or add files in `packrelay/files/`, then run `/packrelay publish`. Client-only updates (client-only mods, resource packs, shaders) go live immediately without restarting the server; server-side or dual-side mods still require a normal server restart. Players are prompted on their next join.
- **Remove old mods from players**: Delete the old `.jar` from `packrelay/files/mods/`, add its exact filename to `remove.mods` in `config/packrelay-server.properties`, and run `/packrelay publish`:
  ```properties
  remove.mods=old-mod-1.0.jar,legacy-addon-2.1.jar
  ```

#### Server Commands (OP Level 4 / Console)

| Command | Description |
| :--- | :--- |
| `/packrelay publish` | Builds and activates a new signed delivery from `packrelay/files/` and `config/packrelay-server.properties` |
| `/packrelay status` | Shows the active revision, file count, total size, excluded count, and server Ed25519 key fingerprint |

---

### For Players (Client)

#### 1. Install Once
1. Install Minecraft **1.20–1.20.1**, **1.20.3–1.20.4**, or **1.21–1.21.1** with **Fabric Loader** and **Fabric API**.
2. Place the matching `packrelay-<version>+<mc>.jar` into your Minecraft instance's `mods/` folder.

#### 2. Join and Review Changes
Connect to the server as usual. If files need to be installed, updated, or removed, the **PackRelay** screen opens before you enter the world:

- **Verify the server key**: On your first join, compare the displayed Ed25519 fingerprint with the server's official Discord or website. PackRelay pins the key to that server address automatically for future joins.
- **Inspect the file list**: Use the search bar and category tabs to review every file and its trust badge:
  - `[VERIFIED]` — Mod SHA-512 matched on Modrinth (downloads directly from Modrinth CDN by default).
  - `[DATA]` — Resource pack, shader pack, or non-code asset.
  - `[UNVERIFIED CODE]` — Custom/unlisted mod JAR or KubeJS script.
  - `[REMOVE]` — Mod scheduled to be removed from your `mods/` folder.
- **Strict Mode *(optional)***: Click **Strict: OFF / ON** (or set `strict.verified_mods_only=true` in `config/packrelay-client.properties`) to block any delivery containing `[UNVERIFIED CODE]`.

#### 3. Approve, Download, and Restart
1. Check **I approve these changes** *(if a server's key ever changes unexpectedly, PackRelay displays a **MITM WARNING** and also requires verifying and checking **I trust this new server key**)*.
2. Click **Download files** *(or **Confirm changes** for removal-only updates)*.
3. When staging finishes, click **Close Minecraft & apply**. PackRelay applies the changes after Minecraft exits and saves any overwritten or removed files in `packrelay/backups/`.
4. Reopen Minecraft and join the server. Future joins skip the prompt automatically whenever your files are already up to date.

---

## Configuration

### Server — `config/packrelay-server.properties`

| Option | Default | Description |
| :--- | :--- | :--- |
| `pack.id` | *(auto UUID)* | Stable pack ID (keep unchanged across updates) |
| `pack.name` | `My Server` | Pack name displayed on the client screen |
| `pack.notes` | *(default text)* | Short release note shown to players |
| `publish.folders` | `mods,resourcepacks,resources,shaderpacks,kubejs` | Folders under `packrelay/files/` to include |
| `remove.mods` | *(empty)* | Comma-separated exact `.jar` filenames to remove from client `mods/` |
| `exclude.mod_ids` | *(empty)* | Additional Fabric mod IDs to exclude (server-only mods and PackRelay itself are always excluded) |
| `exclude.filename_patterns` | `*-dev*.jar` | Comma-separated filename globs to exclude |
| `limits.max_sessions` | `8` | Max concurrent login deliveries (cap: `64`) |
| `limits.max_sessions_per_ip` | `2` | Max concurrent deliveries per IP (cap: `16`) |

### Client — `config/packrelay-client.properties`

| Option | Default | Description |
| :--- | :--- | :--- |
| `verify.modrinth` | `true` | Check offered mod SHA-512 hashes against Modrinth |
| `download.modrinth_cdn` | `true` | Download verified mods from Modrinth CDN (falls back to server relay) |
| `strict.verified_mods_only` | `false` | Block installation if any unverified mod or KubeJS script is offered |

---

## Operational Limits & FAQ

- **Delivery Limits:** Maximum **256 MiB** per single file, **2 GiB** total per published pack, and **2,048** files per manifest.
- **Why is `online-mode=true` required? What about proxies or Open-to-LAN?**
  PackRelay relies on Minecraft's encrypted login channel to protect offers and file chunks in transit. Remote servers must run `online-mode=true` (unencrypted connections are permitted only on `127.0.0.1` / `::1` for local testing). Backend servers behind a proxy (such as Velocity or BungeeCord) running with `online-mode=false` cannot use PackRelay for remote players, and Singleplayer / Open-to-LAN worlds skip delivery automatically.
- **Moving your server to a new host:** Copy `packrelay/server.key` along with your world and `config/packrelay-server.properties`. Losing `server.key` generates a new fingerprint and triggers a **MITM WARNING** for existing players until they verify the new key.
- **Verifying release downloads (`SHA256SUMS.txt`):**
  ```bash
  # Linux / macOS
  sha256sum -c SHA256SUMS.txt
  ```
  ```powershell
  # Windows PowerShell
  Get-FileHash packrelay-*.jar -Algorithm SHA256
  ```

---

## Security & Recovery

See [SECURITY.md](SECURITY.md) for the security model, trust warnings, vulnerability reporting, and `--recover` rollback instructions.

## Building from Source

PackRelay uses **Stonecutter** to build all supported Minecraft versions from a single codebase. Requires **JDK 21** (compiles `1.20.1` and `1.20.4` to Java 17 bytecode, and `1.21.1` to Java 21 bytecode):

```bash
./gradlew chiseledTest chiseledBuild
```

Output JARs in `build/libs/`:
- `packrelay-<version>+1.20.1.jar`
- `packrelay-<version>+1.20.4.jar`
- `packrelay-<version>+1.21.1.jar`

Release versions are automatically derived from Git tags (`vX.Y.Z`), with `-dev.<commits>` appended on untagged development commits. See [CONTRIBUTING.md](CONTRIBUTING.md) for contributor guidelines.

## License

Copyright (c) 2026 IsZaelye. Licensed under the **GNU Lesser General Public License v3.0 (`LGPL-3.0-only`)** — see [LICENSE](LICENSE) and [COPYING.GPL](COPYING.GPL).
