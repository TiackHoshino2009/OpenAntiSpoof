package com.gigazelensky.antispoof.hook;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.core.ViolationType;
import com.gigazelensky.antispoof.data.ClientPlatform;
import com.gigazelensky.antispoof.data.LogType;
import com.gigazelensky.antispoof.data.PlayerProfile;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.event.Event;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.plugin.EventExecutor;

/**
 * Integrates Lunar Client (Apollo), Badlion ModAPI (badlion:modapi), Feather Client,
 * LabyMod ServerAPI, and Floodgate/Geyser Bedrock detection (reconstructed from IIIllIlllIIIllI,
 * IlIllIlIlllIllI, lIIIlIIlllIlllI).
 */
public final class ClientApiHookManager implements Listener {
    private final AntiSpoofPlugin plugin;
    private final Map<ClientPlatform, Map<UUID, Set<String>>> modsByPlatform = new ConcurrentHashMap<>();
    private final Map<UUID, ClientPlatform> detectedPlatform = new ConcurrentHashMap<>();

    public ClientApiHookManager(AntiSpoofPlugin plugin) {
        this.plugin = plugin;
        for (ClientPlatform p : ClientPlatform.values()) {
            modsByPlatform.put(p, new ConcurrentHashMap<>());
        }
    }

    public void registerHooks() {
        hookLabyModEvents();
    }

    public void handleChannelPayload(UUID uuid, String channel, byte[] data) {
        if (uuid == null || channel == null) {
            return;
        }
        String lower = channel.toLowerCase(Locale.ROOT);
        if ("badlion:modapi".equals(lower) && plugin.getConfigManager().isBadlionEnabled()) {
            detectedPlatform.put(uuid, ClientPlatform.BADLION);
            if (plugin.getConfigManager().isDebug()) {
                plugin.getLogger().info("[Debug] Badlion Mod API channel registered by " + uuid);
            }
            parseJsonModList(uuid, ClientPlatform.BADLION, data);
        } else if ((lower.startsWith("lunarclient:") || lower.startsWith("apollo:")) && plugin.getConfigManager().isLunarEnabled()) {
            detectedPlatform.put(uuid, ClientPlatform.LUNAR);
            parseLunarApolloHandshake(uuid, data);
        } else if (lower.startsWith("feather:") && plugin.getConfigManager().isFeatherEnabled()) {
            detectedPlatform.put(uuid, ClientPlatform.FEATHER);
            parseJsonModList(uuid, ClientPlatform.FEATHER, data);
        } else if (lower.startsWith("labymod:") && plugin.getConfigManager().isLabyModEnabled()) {
            detectedPlatform.put(uuid, ClientPlatform.LABYMOD);
            parseJsonModList(uuid, ClientPlatform.LABYMOD, data);
        }
    }

    private void parseLunarApolloHandshake(UUID uuid, byte[] data) {
        if (data == null || data.length == 0) {
            return;
        }
        String text = new String(data, StandardCharsets.UTF_8);
        PlayerProfile profile = plugin.getOrCreateProfile(uuid);
        Set<String> mods = modsByPlatform.get(ClientPlatform.LUNAR).computeIfAbsent(uuid, k -> ConcurrentHashMap.newKeySet());
        // Extract printable ASCII mod identifiers from protobuf payload
        StringBuilder tok = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == ':') {
                tok.append(c);
            } else {
                recordCandidateMod(uuid, ClientPlatform.LUNAR, tok.toString(), mods, profile);
                tok.setLength(0);
            }
        }
        recordCandidateMod(uuid, ClientPlatform.LUNAR, tok.toString(), mods, profile);
    }

    private void parseJsonModList(UUID uuid, ClientPlatform platform, byte[] data) {
        if (data == null || data.length == 0) {
            return;
        }
        String text = new String(data, StandardCharsets.UTF_8);
        PlayerProfile profile = plugin.getOrCreateProfile(uuid);
        Set<String> mods = modsByPlatform.get(platform).computeIfAbsent(uuid, k -> ConcurrentHashMap.newKeySet());
        for (String blocked : plugin.getConfigManager().getBlockedClientMods(platform)) {
            if (text.toLowerCase(Locale.ROOT).contains(blocked)) {
                mods.add(blocked);
                profile.addClientReportedMod(blocked);
                Player p = plugin.getServer().getPlayer(uuid);
                if (p != null) {
                    String vt = platform == ClientPlatform.LUNAR ? ViolationType.LUNAR_MOD_BLOCKED : ViolationType.CLIENT_MOD_BLOCKED;
                    plugin.flagPlayer(p, vt, platform.getDisplayName() + " blocked mod/addon: " + blocked);
                }
            }
        }
    }

    private void recordCandidateMod(UUID uuid, ClientPlatform platform, String token, Set<String> mods, PlayerProfile profile) {
        if (token.length() < 3 || token.length() > 48) {
            return;
        }
        String lower = token.toLowerCase(Locale.ROOT);
        if (lower.startsWith("lunarclient") || lower.startsWith("apollo")) {
            return;
        }
        if (plugin.getConfigManager().getBlockedClientMods(platform).contains(lower)) {
            mods.add(token);
            profile.addClientReportedMod(token);
            Player p = plugin.getServer().getPlayer(uuid);
            if (p != null) {
                plugin.flagPlayer(p, ViolationType.LUNAR_MOD_BLOCKED, "Lunar Client blocked mod: " + token);
            }
        }
    }

    @SuppressWarnings("unchecked")
    private void hookLabyModEvents() {
        String[] candidateEvents = {
            "net.labymod.serverapi.server.bukkit.event.LabyModPlayerJoinEvent",
            "net.labymod.serverapi.server.bukkit.event.LabyModInstalledAddonsUpdateEvent",
            "net.labymod.serverapi.bukkit.event.LabyModPlayerJoinEvent"
        };
        boolean hooked = false;
        for (String className : candidateEvents) {
            try {
                Class<?> raw = Class.forName(className);
                if (!Event.class.isAssignableFrom(raw)) continue;
                Class<? extends Event> eventClass = (Class<? extends Event>) raw;
                EventExecutor exec = (listener, event) -> handleLabyModReflectiveEvent(event);
                Bukkit.getPluginManager().registerEvent(eventClass, this, EventPriority.MONITOR, exec, plugin, true);
                hooked = true;
            } catch (ClassNotFoundException ignored) {
            } catch (Throwable t) {
                if (plugin.getConfigManager().isDebug()) {
                    plugin.getLogger().info("[Debug] Could not hook LabyMod event " + className + ": " + t.getMessage());
                }
            }
        }
        if (hooked && plugin.getConfigManager().isDebug()) {
            plugin.getLogger().info("[Debug] Hooked LabyMod Server API events.");
        }
    }

    private void handleLabyModReflectiveEvent(Event event) {
        try {
            Object labyPlayer = event.getClass().getMethod("labyModPlayer").invoke(event);
            if (labyPlayer == null) return;
            UUID uuid = (UUID) labyPlayer.getClass().getMethod("getUniqueId").invoke(labyPlayer);
            if (uuid == null) return;
            detectedPlatform.put(uuid, ClientPlatform.LABYMOD);
            plugin.getPlayerLogManager().log(uuid, LogType.INFO, "LabyMod ServerAPI event received: " + event.getEventName());
        } catch (Throwable ignored) {
        }
    }

    public boolean isBedrockPlayer(Player player) {
        if (player == null) {
            return false;
        }
        // Check Floodgate API reflectively if present
        try {
            Class<?> apiCls = Class.forName("org.geysermc.floodgate.api.FloodgateApi");
            Object api = apiCls.getMethod("getInstance").invoke(null);
            if (api != null) {
                Object res = apiCls.getMethod("isFloodgatePlayer", UUID.class).invoke(api, player.getUniqueId());
                if (Boolean.TRUE.equals(res)) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        // Fallback: Geyser UUID prefix check (00000000-0000-0000-...)
        return player.getUniqueId().getMostSignificantBits() == 0L;
    }

    public ClientPlatform getDetectedPlatform(UUID uuid) {
        return detectedPlatform.get(uuid);
    }

    public Set<String> getClientMods(ClientPlatform platform, UUID uuid) {
        Map<UUID, Set<String>> map = modsByPlatform.get(platform);
        if (map == null) return Set.of();
        return Collections.unmodifiableSet(map.getOrDefault(uuid, Set.of()));
    }

    public Map<UUID, Set<String>> getAllPlatformPlayers(ClientPlatform platform) {
        return Collections.unmodifiableMap(modsByPlatform.getOrDefault(platform, Map.of()));
    }
}
