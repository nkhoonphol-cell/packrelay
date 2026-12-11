package com.packrelay.net;

import com.packrelay.core.Manifest;
import com.packrelay.core.PackRelayConstants;
import com.packrelay.server.PackPublisher;
//? if >=1.20.5 {
/*import net.fabricmc.fabric.api.networking.v1.LoginPacketSender;*/
//?} else {
import net.fabricmc.fabric.api.networking.v1.PacketSender;
//?}
import java.io.IOException;
import java.net.InetAddress;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

/** Synchronized per-connection login transfer state machine with pre-consent, pulse, idle, and max-session deadlines. */
public final class ServerSession {
    public static final long PRE_CONSENT_TIMEOUT = PackRelayConstants.PRE_CONSENT_TIMEOUT_NANOS;
    public static final long PULSE_INTERVAL = PackRelayConstants.PULSE_INTERVAL_NANOS;
    public static final long PULSE_TIMEOUT = PackRelayConstants.PULSE_TIMEOUT_NANOS;
    public static final long REQUEST_IDLE_TIMEOUT = PackRelayConstants.REQUEST_IDLE_TIMEOUT_NANOS;
    public static final long MAX_SESSION = PackRelayConstants.MAX_SESSION_NANOS;

    final PackPublisher.PublishedPack pack;
    //? if >=1.20.5 {
    /*final LoginPacketSender sender;*/
    //?} else {
    final PacketSender sender;
    //?}
    final UUID playerId;
    final InetAddress peerIp;
    final CompletableFuture<Void> gate = new CompletableFuture<>();
    private final long created;
    private final Set<Integer> seen = new HashSet<>();

    private long pulseAt;
    private long transferStartedAt;
    private long lastRequestActivityAt;
    private long next;
    private long served;
    private int index = -1;
    private boolean pulsePending;
    private boolean transferStarted;
    private boolean busy;

    //? if >=1.20.5 {
    /*public ServerSession(PackPublisher.PublishedPack pack, LoginPacketSender sender, UUID playerId, InetAddress peerIp, long created) {*/
    //?} else {
    public ServerSession(PackPublisher.PublishedPack pack, PacketSender sender, UUID playerId, InetAddress peerIp, long created) {
    //?}
        this.pack = pack;
        this.sender = sender;
        this.playerId = playerId;
        this.peerIp = peerIp;
        this.created = created;
        this.pulseAt = created;
        this.lastRequestActivityAt = created;
    }

    public UUID playerId() {
        return playerId;
    }

    public InetAddress peerIp() {
        return peerIp;
    }

    public synchronized String timeoutReason(long now) {
        if (pulsePending && now - pulseAt > PULSE_TIMEOUT) {
            return "PackRelay keepalive timed out. Reconnect to try again.";
        }
        if (!transferStarted && now - created > PRE_CONSENT_TIMEOUT) {
            return "PackRelay approval timed out. Reconnect to try again.";
        }
        if (transferStarted && !busy && now - lastRequestActivityAt > REQUEST_IDLE_TIMEOUT) {
            return "PackRelay download stalled. Reconnect to try again.";
        }
        if (transferStarted && now - transferStartedAt > MAX_SESSION) {
            return "PackRelay delivery timed out. Reconnect to try again.";
        }
        return null;
    }

    public synchronized boolean isExpired(long now) {
        return timeoutReason(now) != null;
    }

    public synchronized boolean beginPulseIfDue(long now) {
        if (!pulsePending && now - pulseAt > PULSE_INTERVAL) {
            pulseAt = now;
            pulsePending = true;
            return true;
        }
        return false;
    }

    public synchronized void ackPulse(long now) {
        pulsePending = false;
        pulseAt = now;
    }

    public synchronized boolean canReady() {
        return served == 0 && !transferStarted && !busy;
    }

    /**
     * Marks that the client has explicitly consented and is actively downloading verified mods from Modrinth CDN.
     * Transitions out of PRE_CONSENT_TIMEOUT while keeping REQUEST_IDLE_TIMEOUT and MAX_SESSION active.
     */
    public synchronized void beginCdnSync(long now) throws IOException {
        if (busy) {
            throw new IOException("Too many outstanding requests");
        }
        if (served > 0) {
            throw new IOException("Invalid CDN sync after relay started");
        }
        if (!transferStarted) {
            transferStarted = true;
            transferStartedAt = now;
        }
        lastRequestActivityAt = now;
    }

    public synchronized void beginRequest(int index, long offset, long now) throws IOException {
        if (busy) {
            throw new IOException("Too many outstanding requests");
        }
        if (this.index != index) {
            if (offset != 0 || seen.contains(index)
                    || (this.index >= 0 && next != pack.manifest().entries().get(this.index).size())) {
                throw new IOException("Invalid file sequence");
            }
            seen.add(index);
            this.index = index;
            next = 0;
        }
        if (offset != next) {
            throw new IOException("Invalid file offset");
        }
        if (!transferStarted) {
            transferStarted = true;
            transferStartedAt = now;
        }
        lastRequestActivityAt = now;
        busy = true;
    }

    public synchronized void completeChunk(int size, long now) throws IOException {
        served += size;
        if (served > Manifest.MAX_TOTAL) {
            throw new IOException("Transfer exceeds limit");
        }
        next += size;
        lastRequestActivityAt = now;
        busy = false;
    }
}
