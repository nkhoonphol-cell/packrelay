package com.packrelay.net;

import com.packrelay.core.Manifest;
import com.packrelay.core.PackRelayConstants;
import com.packrelay.security.ServerIdentity;
import net.fabricmc.fabric.api.event.Event;
import net.fabricmc.fabric.api.networking.v1.PacketByteBufs;
import net.minecraft.network.PacketByteBuf;
import net.minecraft.util.Identifier;
import java.io.IOException;
import java.util.Arrays;

/** Login-phase wire channels, deterministic Fabric event phase ordering, and signed-offer packet codec. */
public final class Wire {
    public static final Identifier OFFER = id("offer_v1");
    public static final Identifier FILE = id("file_v1");
    public static final Identifier PULSE = id("pulse_v1");
    public static final Identifier PHASE_EARLY = id("early");
    public static final Identifier PHASE_LATE = id("late");

    private static Identifier id(String path) {
        //? if >=1.21 {
        /*return Identifier.of(PackRelayConstants.MOD_ID, path);*/
        //?} else {
        return new Identifier(PackRelayConstants.MOD_ID, path);
        //?}
    }

    /** Registers a Fabric event listener guaranteed to execute BEFORE Event.DEFAULT_PHASE regardless of mod load order. */
    public static <T> void registerEarly(Event<T> event, T listener) {
        event.addPhaseOrdering(PHASE_EARLY, Event.DEFAULT_PHASE);
        event.register(PHASE_EARLY, listener);
    }

    /** Registers a Fabric event listener guaranteed to execute AFTER Event.DEFAULT_PHASE regardless of mod load order. */
    public static <T> void registerLate(Event<T> event, T listener) {
        event.addPhaseOrdering(Event.DEFAULT_PHASE, PHASE_LATE);
        event.register(PHASE_LATE, listener);
    }

    public static final int READY = 0;
    public static final int REQUEST = 1;
    public static final int FINISHED = 2;
    public static final int DECLINE = 3;
    public static final int CDN_SYNC = 4;
    public static final int CDN_SYNC_ACK_INDEX = -1;

    public record OfferPayload(byte[] manifestBytes, byte[] publicKeyX509, byte[] signature) {
        public OfferPayload {
            manifestBytes = manifestBytes.clone();
            publicKeyX509 = publicKeyX509.clone();
            signature = signature.clone();
        }

        @Override
        public byte[] manifestBytes() {
            return manifestBytes.clone();
        }

        @Override
        public byte[] publicKeyX509() {
            return publicKeyX509.clone();
        }

        @Override
        public byte[] signature() {
            return signature.clone();
        }

        @Override
        public boolean equals(Object o) {
            return this == o || (o instanceof OfferPayload other
                    && Arrays.equals(manifestBytes, other.manifestBytes)
                    && Arrays.equals(publicKeyX509, other.publicKeyX509)
                    && Arrays.equals(signature, other.signature));
        }

        @Override
        public int hashCode() {
            int r = Arrays.hashCode(manifestBytes);
            r = 31 * r + Arrays.hashCode(publicKeyX509);
            r = 31 * r + Arrays.hashCode(signature);
            return r;
        }
    }

    private Wire() {}

    public static PacketByteBuf writeOffer(byte[] canonicalManifest, byte[] publicKeyX509, byte[] signature) {
        PacketByteBuf buf = PacketByteBufs.create();
        buf.writeByteArray(canonicalManifest);
        buf.writeByteArray(publicKeyX509);
        buf.writeByteArray(signature);
        return buf;
    }

    public static OfferPayload readOffer(PacketByteBuf buf) throws IOException {
        try {
            byte[] manifestBytes = buf.readByteArray(Manifest.MAX_MANIFEST);
            byte[] publicKey = buf.readByteArray(ServerIdentity.MAX_KEY_BYTES);
            byte[] signature = buf.readByteArray(ServerIdentity.MAX_SIGNATURE_BYTES);
            if (buf.isReadable()) {
                throw new IOException("Trailing offer data");
            }
            if (publicKey.length == 0 || signature.length == 0) {
                throw new IOException("Missing server signature");
            }
            return new OfferPayload(manifestBytes, publicKey, signature);
        } catch (RuntimeException e) {
            throw new IOException("Malformed offer packet", e);
        }
    }

    public static PacketByteBuf response(int action, String revision) {
        PacketByteBuf buf = PacketByteBufs.create();
        buf.writeByte(action);
        buf.writeString(revision, 64);
        return buf;
    }

    public static PacketByteBuf request(String revision, int index, long offset) {
        PacketByteBuf buf = response(REQUEST, revision);
        buf.writeVarInt(index);
        buf.writeLong(offset);
        return buf;
    }

    public static PacketByteBuf cdnSyncAck() {
        PacketByteBuf buf = PacketByteBufs.create();
        buf.writeVarInt(CDN_SYNC_ACK_INDEX);
        buf.writeLong(0L);
        buf.writeByteArray(new byte[0]);
        return buf;
    }
}
