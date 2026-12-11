# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` (Fabric `1.20–1.20.1`, `1.20.3–1.20.4`, `1.21–1.21.1`) | Yes |

## Reporting a Vulnerability

Please **do not** open a public issue for security vulnerabilities.
Report them privately via **GitHub Security Advisories** on this repository with steps to reproduce and affected versions.

## Security Model

- **Encrypted Transport**: Remote connections require `online-mode=true` and an encrypted Minecraft login channel. Unencrypted connections are restricted to loopback (`127.0.0.1` / `::1`).
- **Signed Offers & Key Pinning**: Servers sign offers with an Ed25519 key (`packrelay/server.key`). Clients pin keys per server address (TOFU) and require explicit re-confirmation if a key changes.
- **No Arbitrary URLs / No Inventory Scanning**: Clients never scan or upload their local `mods/` list and never accept custom download URLs from servers. Modrinth verification and CDN downloads are strictly restricted to `api.modrinth.com` and `cdn.modrinth.com` with full size, SHA-256, and SHA-512 checks.
- **Sandboxed Post-Exit Apply**: Writes are restricted to `mods/`, `resourcepacks/`, `resources/`, `shaderpacks/`, and `kubejs/` with symlink/junction rejection, pre-consent file checks, and non-destructive backups under `packrelay/backups/`.

## Trust Warnings

- **Mods and KubeJS scripts execute code on your PC** once Minecraft restarts. Modrinth verification confirms a file matches a Modrinth release hash, not that it is audited malware-free. Only approve deliveries from servers you trust, or enable `strict.verified_mods_only=true` in `config/packrelay-client.properties`.
- **First-Connection Verification**: On your first join to a server, verify the displayed Ed25519 fingerprint against the server's official Discord or website.
- **Protect `packrelay/server.key`**: Server operators should treat `packrelay/server.key` as a private credential and never commit or share it.

## Emergency Rollback (`--recover`)

If power loss interrupts an install (`packrelay/staging/<txId>/journal.bin` exists without `complete.txt`), close Minecraft and run:

```bash
java -cp "<gameDir>/packrelay/helper/apply-<sha256>.jar" \
  com.packrelay.installer.ApplyMain \
  "<gameDir>" "<txId>" --recover
```

This verifies backups and restores all modified files to their pre-install state.
