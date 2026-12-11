package com.packrelay.core;

import java.time.Duration;

/** Shared protocol, storage, and safety constants for PackRelay. Pure JDK 17. */
public final class PackRelayConstants {
    public static final String MOD_ID = "packrelay";
    public static final String DISPLAY_NAME = "PackRelay";
    public static final String DATA_DIR = "packrelay";

    public static final int PROTOCOL_VERSION = 1;
    public static final int MAX_ENTRIES = 2048;
    public static final int MAX_MANIFEST = 768 * 1024;
    public static final int MAX_OFFER_PACKET = MAX_MANIFEST + 2048;
    public static final int CHUNK_BYTES = 256 * 1024;
    public static final long MAX_FILE = 256L * 1024 * 1024;
    public static final long MAX_TOTAL = 2L * 1024 * 1024 * 1024;
    public static final long MAX_OBJECT_CACHE = 2L * MAX_TOTAL;

    public static final int MAX_MOD_JSON_BYTES = 128 * 1024;
    public static final int MAX_ZIP_ENTRIES = 65_536;
    public static final int MAX_WALK_DEPTH = 16;
    public static final int MAX_JSON_NESTING = 64;

    public static final long PRE_CONSENT_TIMEOUT_NANOS = Duration.ofMinutes(5).toNanos();
    public static final long PULSE_INTERVAL_NANOS = Duration.ofSeconds(10).toNanos();
    public static final long PULSE_TIMEOUT_NANOS = Duration.ofSeconds(30).toNanos();
    public static final long REQUEST_IDLE_TIMEOUT_NANOS = Duration.ofSeconds(60).toNanos();
    public static final long MAX_SESSION_NANOS = Duration.ofMinutes(45).toNanos();
    public static final long CLIENT_CHUNK_IDLE_TIMEOUT_NANOS = Duration.ofSeconds(45).toNanos();

    public static final int DEFAULT_MAX_SESSIONS = 8;
    public static final int HARD_MAX_SESSIONS = 64;
    public static final int MAX_SESSIONS_PER_UUID = 1;
    public static final int DEFAULT_MAX_SESSIONS_PER_IP = 2;
    public static final int HARD_MAX_SESSIONS_PER_IP = 16;

    /** Minimum headroom required on target filesystem before staging or applying changes. */
    public static final long DISK_SPACE_SAFETY_MARGIN = 16L * 1024 * 1024;

    private PackRelayConstants() {}
}
