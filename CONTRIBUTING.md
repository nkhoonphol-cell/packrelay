# Contributing to PackRelay

Thank you for your interest in contributing to **PackRelay**!

## Development Setup

- **JDK:** Java 21 (builds `1.20.1` and `1.20.4` to Java 17 bytecode and `1.21.1` to Java 21 bytecode via Stonecutter)
- **Multi-version tool:** Stonecutter (`vcsVersion = 1.20.1` in `stonecutter.gradle.kts`)

Run the full multi-version test and build suite before opening a pull request:

```bash
./gradlew chiseledTest chiseledBuild
```

## Architecture & Security Guidelines

- **Keep Core Packages Pure Java:** `com.packrelay.core`, `com.packrelay.security`, `com.packrelay.installer`, and `com.packrelay.server` must stay pure JDK 17 with zero Minecraft/Fabric imports so they remain auditable and portable across loaders.
- **Preserve Security Invariants:**
  - Never weaken `online-mode=true` / encrypted remote login enforcement.
  - Never scan or transmit a client's local `mods/` inventory to a server.
  - Never accept arbitrary download URLs from game servers or follow redirects on Modrinth CDN requests.
  - Never write outside the 5 allowlisted directories (`mods/`, `resourcepacks/`, `resources/`, `shaderpacks/`, `kubejs/`) or bypass symlink / Windows NTFS junction / Win32 name checks.
- **Stonecutter Hygiene:** Always keep active VCS version aligned (`./gradlew "Reset active project"`) before committing.

## Reporting Security Issues

Please do **not** open a public issue or PR for security vulnerabilities. Report them privately via **GitHub Security Advisories** as described in [SECURITY.md](SECURITY.md).

## License

By contributing to PackRelay, you agree that your contributions will be licensed under the **GNU Lesser General Public License v3.0 (`LGPL-3.0-only`)** — see [LICENSE](LICENSE) and [COPYING.GPL](COPYING.GPL).
