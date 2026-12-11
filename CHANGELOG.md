# Changelog

All notable user-facing changes to **PackRelay** are documented in this file.

## [1.0.0] - 2026-12-11

### Added
- **Multi-Version Fabric Support:** Single codebase releasing dedicated builds for Minecraft **1.20–1.20.1** (Java 17), **1.20.3–1.20.4** (Java 17), and **1.21–1.21.1** (Java 21).
- **Consent-First Login-Phase Delivery:** Delivers curated `mods`, `resourcepacks`, `resources`, `shaderpacks`, and `kubejs` files—plus named mod removal via `remove.mods`—inside Minecraft's encrypted `online-mode=true` login channel with zero extra ports.
- **Ed25519 Server Identity & Key Pinning (TOFU):** Servers sign every offer with `packrelay/server.key`; clients pin server fingerprints per address and show a **MITM WARNING** requiring explicit re-confirmation if a key changes.
- **Modrinth SHA-512 Verification & Official CDN Downloads:** Automatically checks offered mods against Modrinth, marks matches with `[VERIFIED]`, downloads directly from `cdn.modrinth.com` (redirects blocked) with full size, SHA-256, and SHA-512 checks, and supports **Strict Mode** (`strict.verified_mods_only=true`) to block `[UNVERIFIED CODE]`.
- **Safe Post-Exit Installation & Crash Rollback:** Stages downloads in-game and applies file changes only after Minecraft closes via a standalone Java helper, preserving originals in `packrelay/backups/` with atomic journaling and `--recover` rollback.
- **Hardened Filesystem & Mod Priority Guards:** Enforces a strict 5-folder allowlist, blocks symlinks, Windows NTFS directory junctions, and Win32 reserved names, prevents phantom joins, and uses explicit Mixin priority (`500`) and Fabric event phase ordering.
- **Server Management Commands:** Added `/packrelay publish` and `/packrelay status` (OP level 4 / console).
- **Reproducible CI Releases:** GitHub Actions workflow builds, tests, generates `SHA256SUMS.txt`, and publishes SLSA build provenance attestations.
