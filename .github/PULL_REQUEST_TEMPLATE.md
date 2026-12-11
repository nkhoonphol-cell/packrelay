## Summary

Describe what this pull request changes and why.

## Checklist

- [ ] `./gradlew chiseledTest chiseledBuild` passes cleanly across `1.20.1`, `1.20.4`, and `1.21.1`
- [ ] Pure-JDK packages (`com.packrelay.core`, `com.packrelay.security`, `com.packrelay.installer`, `com.packrelay.server`) remain free of Minecraft/Fabric imports
- [ ] Security invariants preserved (`online-mode=true` transport enforcement, consent-first UI, allowlisted paths, no client `mods/` inventory scanning)
- [ ] Added or updated unit tests covering the change
- [ ] Updated `README.md`, `SECURITY.md`, or `CHANGELOG.md` if user-facing behavior changed
