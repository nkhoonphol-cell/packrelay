package com.packrelay.net;

import com.mojang.authlib.GameProfile;
import com.packrelay.core.PackRelayConstants;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.PlayerManager;
import net.minecraft.util.Uuids;
import java.net.InetAddress;
import java.net.SocketAddress;
import java.util.Collection;
import java.util.UUID;

/** Pre-offer ban/whitelist/fullness checks and configurable per-UUID/per-IP/global admission caps. */
public final class SessionAdmission {
    public interface AccessContext {
        boolean isPlayerBanned(GameProfile normalizedProfile);
        boolean isIpBanned(SocketAddress remoteAddress);
        boolean isWhitelistEnabled();
        boolean isWhitelisted(GameProfile normalizedProfile);
        boolean canBypassPlayerLimit(GameProfile normalizedProfile);
        boolean isServerFull();
    }

    private SessionAdmission() {}

    public static UUID profileId(GameProfile profile) {
        if (profile == null) {
            return null;
        }
        if (profile.getId() != null) {
            return profile.getId();
        }
        String name = profile.getName();
        return (name != null && !name.isBlank()) ? Uuids.getOfflinePlayerUuid(name) : null;
    }

    /** Returns a normalized GameProfile with a non-null UUID (using offline UUID fallback if needed). */
    public static GameProfile normalizedProfile(GameProfile profile) {
        if (profile == null) {
            return null;
        }
        UUID resolved = profileId(profile);
        if (resolved == null || resolved.equals(profile.getId())) {
            return profile;
        }
        return new GameProfile(resolved, profile.getName());
    }

    public static AccessContext fromServer(MinecraftServer server) {
        PlayerManager pm = server.getPlayerManager();
        return new AccessContext() {
            @Override
            public boolean isPlayerBanned(GameProfile normalizedProfile) {
                return normalizedProfile != null && pm.getUserBanList().contains(normalizedProfile);
            }

            @Override
            public boolean isIpBanned(SocketAddress remoteAddress) {
                return remoteAddress != null && pm.getIpBanList().isBanned(remoteAddress);
            }

            @Override
            public boolean isWhitelistEnabled() {
                return pm.isWhitelistEnabled();
            }

            @Override
            public boolean isWhitelisted(GameProfile normalizedProfile) {
                return normalizedProfile != null && pm.isWhitelisted(normalizedProfile);
            }

            @Override
            public boolean canBypassPlayerLimit(GameProfile normalizedProfile) {
                return normalizedProfile != null && pm.canBypassPlayerLimit(normalizedProfile);
            }

            @Override
            public boolean isServerFull() {
                return pm.getCurrentPlayerCount() >= pm.getMaxPlayerCount();
            }
        };
    }

    /**
     * Checks ban, IP-ban, whitelist, and server-fullness BEFORE sending any offer or allocating a transfer slot.
     * Whitelisted players (or those with bypass permission) may pre-download even while the server is full.
     */
    public static String checkAccess(AccessContext ctx, GameProfile rawProfile, SocketAddress remoteAddress) {
        GameProfile normalized = normalizedProfile(rawProfile);
        if (normalized == null || normalized.getId() == null) {
            return "Invalid player profile.";
        }
        if (ctx.isPlayerBanned(normalized)) {
            return "You are banned from this server.";
        }
        if (ctx.isIpBanned(remoteAddress)) {
            return "Your IP address is banned from this server.";
        }
        boolean whitelisted = ctx.isWhitelisted(normalized);
        if (ctx.isWhitelistEnabled() && !whitelisted) {
            return "You are not whitelisted on this server.";
        }
        if (ctx.isServerFull() && !whitelisted && !ctx.canBypassPlayerLimit(normalized)) {
            return "The server is full. Try again shortly.";
        }
        return null;
    }

    public static String admissionError(
            Collection<ServerSession> active,
            UUID playerId,
            InetAddress peerIp,
            int maxSessions,
            int maxSessionsPerIp
    ) {
        int clampedMax = Math.max(1, Math.min(PackRelayConstants.HARD_MAX_SESSIONS, maxSessions));
        int clampedIp = Math.max(1, Math.min(PackRelayConstants.HARD_MAX_SESSIONS_PER_IP, maxSessionsPerIp));
        if (active.size() >= clampedMax) {
            return "PackRelay download slots are busy. Try again shortly.";
        }
        int sameUuid = 0;
        int sameIp = 0;
        boolean checkIp = peerIp != null && !peerIp.isLoopbackAddress();
        for (ServerSession existing : active) {
            if (playerId != null && playerId.equals(existing.playerId())) {
                if (++sameUuid >= PackRelayConstants.MAX_SESSIONS_PER_UUID) {
                    return "A PackRelay download is already active for your account. Wait a moment and reconnect.";
                }
            }
            if (checkIp && peerIp.equals(existing.peerIp())) {
                if (++sameIp >= clampedIp) {
                    return "Too many PackRelay downloads are active from your network. Try again shortly.";
                }
            }
        }
        return null;
    }
}
