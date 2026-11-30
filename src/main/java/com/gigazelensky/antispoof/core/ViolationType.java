package com.gigazelensky.antispoof.core;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Canonical AntiSpoof violation identifiers and default threat-level weights.
 */
public final class ViolationType {
    public static final String JOIN_BRAND = "JOIN_BRAND";
    public static final String VANILLA_WITH_CHANNELS = "VANILLA_WITH_CHANNELS";
    public static final String NON_VANILLA_WITH_CHANNELS = "NON_VANILLA_WITH_CHANNELS";
    public static final String BLOCKED_CHANNEL = "BLOCKED_CHANNEL";
    public static final String CHANNEL_WHITELIST = "CHANNEL_WHITELIST";
    public static final String GEYSER_SPOOF = "GEYSER_SPOOF";
    public static final String NO_BRAND = "NO_BRAND";
    public static final String MISSING_REQUIRED_CHANNELS = "MISSING_REQUIRED_CHANNELS";
    public static final String CLIENT_BRAND = "CLIENT_BRAND";
    public static final String UNKNOWN_BRAND = "UNKNOWN_BRAND";
    public static final String BLOCKED_VIRTUAL_HOST = "BLOCKED_VIRTUAL_HOST";
    public static final String TRANSLATE_TIMEOUT_ANY = "TRANSLATE_TIMEOUT_ANY";
    public static final String TRANSLATE_TIMEOUT_ALL = "TRANSLATE_TIMEOUT_ALL";
    public static final String ANVIL_TIMEOUT_ANY = "ANVIL_TIMEOUT_ANY";
    public static final String ANVIL_TIMEOUT_ALL = "ANVIL_TIMEOUT_ALL";
    public static final String COMMAND_BOOK_BLOCKED = "COMMAND_BOOK_BLOCKED";
    public static final String POSSIBLE_PROXY = "POSSIBLE_PROXY";
    public static final String SUSPECTED_PROXY = "SUSPECTED_PROXY";
    public static final String EXTERNAL_REPORT = "EXTERNAL_REPORT";
    public static final String IDENTITY_SPOOF = "IDENTITY_SPOOF";
    public static final String HIDER_PACK_REJECTED = "HIDER_PACK_REJECTED";
    public static final String PROBE_COUNT_MISMATCH = "PROBE_COUNT_MISMATCH";
    public static final String RESOURCE_PACK_SPOOF = "RESOURCE_PACK_SPOOF";
    public static final String RESOURCE_PACK_INTEGRITY = "RESOURCE_PACK_INTEGRITY";
    public static final String ASSET_DETECTED = "ASSET_DETECTED";
    public static final String ASSET_DECLINED = "ASSET_DECLINED";
    public static final String CLIENT_MOD_BLOCKED = "CLIENT_MOD_BLOCKED";
    public static final String CLIENT_BRAND_SPOOF = "CLIENT_BRAND_SPOOF";
    public static final String LUNAR_MOD_BLOCKED = "LUNAR_MOD_BLOCKED";
    public static final String LUNAR_BRAND_SPOOF = "LUNAR_BRAND_SPOOF";
    public static final String IDENTITY_HIDER_PACK = "IDENTITY_HIDER_PACK";
    public static final String IDENTITY_PROBE_MISMATCH = "IDENTITY_PROBE_MISMATCH";
    public static final String IDENTITY_RESOURCE_SPOOF = "IDENTITY_RESOURCE_SPOOF";
    public static final String KEY_SPOOF_DETECTED = "KEY_SPOOF_DETECTED";
    public static final String KEY_SPOOF_RP_REJECTED = "KEY_SPOOF_RP_REJECTED";

    public static final Map<String, Integer> DEFAULT_WEIGHTS;
    public static final Set<String> KNOWN_TYPES;

    static {
        Map<String, Integer> m = new LinkedHashMap<>();
        m.put(VANILLA_WITH_CHANNELS, 10);
        m.put(NON_VANILLA_WITH_CHANNELS, 12);
        m.put(BLOCKED_CHANNEL, 15);
        m.put(CHANNEL_WHITELIST, 15);
        m.put(GEYSER_SPOOF, 25);
        m.put(NO_BRAND, 8);
        m.put(MISSING_REQUIRED_CHANNELS, 20);
        m.put(UNKNOWN_BRAND, 10);
        m.put(BLOCKED_VIRTUAL_HOST, 16);
        m.put(TRANSLATE_TIMEOUT_ANY, 5);
        m.put(TRANSLATE_TIMEOUT_ALL, 10);
        m.put(ANVIL_TIMEOUT_ANY, 5);
        m.put(ANVIL_TIMEOUT_ALL, 10);
        m.put(POSSIBLE_PROXY, 8);
        m.put(SUSPECTED_PROXY, 18);
        m.put(EXTERNAL_REPORT, 12);
        m.put(IDENTITY_SPOOF, 25);
        m.put(HIDER_PACK_REJECTED, 15);
        m.put(PROBE_COUNT_MISMATCH, 15);
        m.put(RESOURCE_PACK_SPOOF, 20);
        m.put(RESOURCE_PACK_INTEGRITY, 20);
        m.put(ASSET_DETECTED, 20);
        m.put(ASSET_DECLINED, 12);
        m.put(CLIENT_MOD_BLOCKED, 15);
        m.put(CLIENT_BRAND_SPOOF, 20);
        m.put(LUNAR_MOD_BLOCKED, 15);
        m.put(LUNAR_BRAND_SPOOF, 20);
        m.put(KEY_SPOOF_DETECTED, 25);
        m.put(KEY_SPOOF_RP_REJECTED, 12);
        DEFAULT_WEIGHTS = Collections.unmodifiableMap(m);
        KNOWN_TYPES = Collections.unmodifiableSet(m.keySet());
    }

    private ViolationType() {
    }
}
