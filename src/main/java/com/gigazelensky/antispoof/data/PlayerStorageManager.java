package com.gigazelensky.antispoof.data;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.reflect.TypeToken;
import java.io.File;
import java.io.IOException;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Level;

/**
 * Persistent Gson storage for player identity fingerprints, alt-account clusters, and staff alert preferences
 * (reconstructed from lIlIIlllllIIlII).
 */
public final class PlayerStorageManager {
    private static final Type PLAYER_MAP_TYPE = new TypeToken<Map<String, StoredPlayerRecord>>() {}.getType();

    private final AntiSpoofPlugin plugin;
    private final File storageDir;
    private final File playerMapFile;
    private final File staffPrefsFile;
    private final Gson gson = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();

    private final Map<UUID, StoredPlayerRecord> recordsByUuid = new ConcurrentHashMap<>();
    private final Map<String, Set<UUID>> uuidsByFingerprint = new ConcurrentHashMap<>();
    private final Map<UUID, Boolean> staffAlertPrefs = new ConcurrentHashMap<>();
    private final AtomicLong nextClusterId = new AtomicLong(1L);

    public static final class StoredPlayerRecord {
        public String uuid;
        public String lastName;
        public String fingerprint;
        public long clusterId;
        public long firstSeen;
        public long lastSeen;
        public boolean banned;
        public boolean flagged;
    }

    public PlayerStorageManager(AntiSpoofPlugin plugin) {
        this.plugin = plugin;
        this.storageDir = new File(plugin.getDataFolder(), "data");
        if (!storageDir.exists()) {
            storageDir.mkdirs();
        }
        this.playerMapFile = new File(storageDir, "player_map.json");
        this.staffPrefsFile = new File(storageDir, "staff_alerts.json");
        loadAll();
    }

    public synchronized void loadAll() {
        recordsByUuid.clear();
        uuidsByFingerprint.clear();
        if (playerMapFile.exists()) {
            try {
                String json = Files.readString(playerMapFile.toPath(), StandardCharsets.UTF_8);
                Map<String, StoredPlayerRecord> map = gson.fromJson(json, PLAYER_MAP_TYPE);
                if (map != null) {
                    long maxCluster = 0L;
                    for (Map.Entry<String, StoredPlayerRecord> e : map.entrySet()) {
                        try {
                            UUID u = UUID.fromString(e.getKey());
                            StoredPlayerRecord rec = e.getValue();
                            if (rec == null) continue;
                            rec.uuid = u.toString();
                            recordsByUuid.put(u, rec);
                            if (rec.fingerprint != null && !rec.fingerprint.isBlank()) {
                                uuidsByFingerprint.computeIfAbsent(rec.fingerprint, k -> ConcurrentHashMap.newKeySet()).add(u);
                            }
                            if (rec.clusterId > maxCluster) {
                                maxCluster = rec.clusterId;
                            }
                        } catch (IllegalArgumentException ignored) {
                        }
                    }
                    nextClusterId.set(maxCluster + 1L);
                }
            } catch (Exception e) {
                plugin.getLogger().log(Level.WARNING, "Failed to load player_map.json", e);
            }
        }
        staffAlertPrefs.clear();
        if (staffPrefsFile.exists()) {
            try {
                Type prefType = new TypeToken<Map<String, Boolean>>() {}.getType();
                Map<String, Boolean> map = gson.fromJson(Files.readString(staffPrefsFile.toPath(), StandardCharsets.UTF_8), prefType);
                if (map != null) {
                    for (Map.Entry<String, Boolean> e : map.entrySet()) {
                        try {
                            staffAlertPrefs.put(UUID.fromString(e.getKey()), Boolean.TRUE.equals(e.getValue()));
                        } catch (IllegalArgumentException ignored) {
                        }
                    }
                }
            } catch (Exception e) {
                plugin.getLogger().log(Level.WARNING, "Failed to load staff_alerts.json", e);
            }
        }
    }

    public synchronized void saveAll() {
        try {
            Map<String, StoredPlayerRecord> out = new LinkedHashMap<>();
            for (Map.Entry<UUID, StoredPlayerRecord> e : recordsByUuid.entrySet()) {
                out.put(e.getKey().toString(), e.getValue());
            }
            Files.writeString(playerMapFile.toPath(), gson.toJson(out), StandardCharsets.UTF_8);
        } catch (IOException e) {
            plugin.getLogger().log(Level.WARNING, "Failed to save player_map.json", e);
        }
        try {
            Map<String, Boolean> out = new LinkedHashMap<>();
            for (Map.Entry<UUID, Boolean> e : staffAlertPrefs.entrySet()) {
                out.put(e.getKey().toString(), e.getValue());
            }
            Files.writeString(staffPrefsFile.toPath(), gson.toJson(out), StandardCharsets.UTF_8);
        } catch (IOException e) {
            plugin.getLogger().log(Level.WARNING, "Failed to save staff_alerts.json", e);
        }
    }

    public long recordIdentity(UUID uuid, String name, String fingerprint, long timestamp, boolean flagged, boolean banned) {
        if (uuid == null || fingerprint == null || fingerprint.isBlank()) {
            return -1L;
        }
        Set<UUID> existing = uuidsByFingerprint.computeIfAbsent(fingerprint, k -> ConcurrentHashMap.newKeySet());
        long clusterId = -1L;
        for (UUID member : existing) {
            StoredPlayerRecord mr = recordsByUuid.get(member);
            if (mr != null && mr.clusterId > 0L) {
                clusterId = mr.clusterId;
                break;
            }
        }
        if (clusterId <= 0L) {
            clusterId = nextClusterId.getAndIncrement();
        }
        final long assignedCluster = clusterId;
        StoredPlayerRecord rec = recordsByUuid.computeIfAbsent(uuid, k -> {
            StoredPlayerRecord r = new StoredPlayerRecord();
            r.uuid = uuid.toString();
            r.firstSeen = timestamp;
            return r;
        });
        rec.lastName = name;
        rec.fingerprint = fingerprint;
        rec.clusterId = assignedCluster;
        rec.lastSeen = timestamp;
        if (flagged) rec.flagged = true;
        if (banned) rec.banned = true;
        existing.add(uuid);
        saveAll();
        return assignedCluster;
    }

    public Optional<String> getFingerprint(UUID uuid) {
        StoredPlayerRecord rec = recordsByUuid.get(uuid);
        return rec == null || rec.fingerprint == null ? Optional.empty() : Optional.of(rec.fingerprint);
    }

    public Optional<IdentityRecord> getIdentityRecord(UUID uuid) {
        StoredPlayerRecord rec = recordsByUuid.get(uuid);
        if (rec == null || rec.fingerprint == null) {
            return Optional.empty();
        }
        Set<UUID> cluster = uuidsByFingerprint.getOrDefault(rec.fingerprint, Collections.emptySet());
        List<String> all = new ArrayList<>();
        List<String> alts = new ArrayList<>();
        for (UUID member : cluster) {
            StoredPlayerRecord mr = recordsByUuid.get(member);
            String label = mr != null && mr.lastName != null ? mr.lastName : member.toString();
            all.add(label);
            if (!member.equals(uuid)) {
                alts.add(label);
            }
        }
        return Optional.of(new IdentityRecord(all, alts));
    }

    public Set<UUID> getLinkedAccounts(UUID uuid) {
        StoredPlayerRecord rec = recordsByUuid.get(uuid);
        if (rec == null || rec.fingerprint == null) {
            return Collections.emptySet();
        }
        return Collections.unmodifiableSet(new LinkedHashSet<>(uuidsByFingerprint.getOrDefault(rec.fingerprint, Set.of())));
    }

    public Map<UUID, StoredPlayerRecord> getAllRecords() {
        return Collections.unmodifiableMap(recordsByUuid);
    }

    public Boolean getStaffAlertPreference(UUID uuid) {
        return staffAlertPrefs.get(uuid);
    }

    public void setStaffAlertPreference(UUID uuid, boolean enabled) {
        staffAlertPrefs.put(uuid, enabled);
        saveAll();
    }
}
