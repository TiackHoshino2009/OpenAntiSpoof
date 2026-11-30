package com.gigazelensky.antispoof.packet;

import com.github.retrooper.packetevents.event.PacketListenerAbstract;
import com.github.retrooper.packetevents.event.PacketListenerPriority;
import com.github.retrooper.packetevents.event.PacketReceiveEvent;
import com.github.retrooper.packetevents.protocol.packettype.PacketType;
import com.github.retrooper.packetevents.util.KnownPack;
import com.github.retrooper.packetevents.wrapper.configuration.client.WrapperConfigClientPluginMessage;
import com.github.retrooper.packetevents.wrapper.configuration.client.WrapperConfigClientSelectKnownPacks;
import com.github.retrooper.packetevents.wrapper.handshaking.client.WrapperHandshakingClientHandshake;
import com.github.retrooper.packetevents.wrapper.play.client.WrapperPlayClientPluginMessage;
import com.github.retrooper.packetevents.wrapper.play.client.WrapperPlayClientSettings;
import com.gigazelensky.antispoof.config.BrandRuleConfig;
import com.gigazelensky.antispoof.config.ConfigManager;
import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.core.ViolationType;
import com.gigazelensky.antispoof.data.PlayerProfile;
import com.gigazelensky.antispoof.util.SchedulerUtil;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerLoginEvent;
import org.bukkit.event.player.PlayerQuitEvent;

/**
 * Intercepts Handshake virtual host, Configuration & Play plugin messages (minecraft:brand,
 * minecraft:register, minecraft:unregister, mod API channels), and client locale settings
 * (reconstructed from llIIlIIIIlIllll + llIlIIIlIIIIlIl).
 */
public final class BrandChannelListener extends PacketListenerAbstract implements Listener {
    private final AntiSpoofPlugin plugin;
    private final Map<String, String> pendingVirtualHostByName = new ConcurrentHashMap<>();
    private final Map<UUID, List<String>> configPacketTrace = new ConcurrentHashMap<>();

    public BrandChannelListener(AntiSpoofPlugin plugin) {
        super(PacketListenerPriority.NORMAL);
        this.plugin = plugin;
    }

    @Override
    public void onPacketReceive(PacketReceiveEvent event) {
        var type = event.getPacketType();
        if (type == PacketType.Handshaking.Client.HANDSHAKE) {
            WrapperHandshakingClientHandshake hs = new WrapperHandshakingClientHandshake(event);
            String host = hs.getServerAddress();
            int port = hs.getServerPort();
            String combined = (host == null ? "" : host) + ":" + port;
            if (event.getUser() != null && event.getUser().getName() != null) {
                pendingVirtualHostByName.put(event.getUser().getName().toLowerCase(Locale.ROOT), combined);
            }
            return;
        }

        UUID uuid = event.getUser() != null ? event.getUser().getUUID() : null;
        if (uuid == null) {
            return;
        }

        if (type == PacketType.Configuration.Client.PLUGIN_MESSAGE) {
            WrapperConfigClientPluginMessage msg = new WrapperConfigClientPluginMessage(event);
            recordConfigPacket(uuid, "PLUGIN_MSG(" + msg.getChannelName() + ",len=" + (msg.getData() == null ? 0 : msg.getData().length) + ")");
            handlePluginMessage(uuid, msg.getChannelName(), msg.getData());
        } else if (type == PacketType.Configuration.Client.CLIENT_SETTINGS) {
            recordConfigPacket(uuid, "CLIENT_SETTINGS");
        } else if (type == PacketType.Configuration.Client.SELECT_KNOWN_PACKS) {
            WrapperConfigClientSelectKnownPacks kp = new WrapperConfigClientSelectKnownPacks(event);
            List<String> packs = new ArrayList<>();
            if (kp.getKnownPacks() != null) {
                for (KnownPack p : kp.getKnownPacks()) {
                    packs.add(p.getNamespace() + ":" + p.getId() + "@" + p.getVersion());
                }
            }
            recordConfigPacket(uuid, "KNOWN_PACKS" + packs);
        } else if (type == PacketType.Configuration.Client.CONFIGURATION_END_ACK) {
            recordConfigPacket(uuid, "CONFIG_END_ACK");
            List<String> trace = configPacketTrace.get(uuid);
            if (trace != null && plugin.getConfigManager().isDebug()) {
                plugin.getLogger().info("[ConfigTrace] " + event.getUser().getName() + " seq=" + trace);
            }
        } else if (type == PacketType.Play.Client.PLUGIN_MESSAGE) {
            WrapperPlayClientPluginMessage msg = new WrapperPlayClientPluginMessage(event);
            handlePluginMessage(uuid, msg.getChannelName(), msg.getData());
        } else if (type == PacketType.Play.Client.CLIENT_SETTINGS) {
            WrapperPlayClientSettings settings = new WrapperPlayClientSettings(event);
            if (settings.getLocale() != null && !settings.getLocale().isBlank()) {
                plugin.getPlayerLocales().put(uuid, settings.getLocale());
            }
        }
    }

    private void recordConfigPacket(UUID uuid, String label) {
        configPacketTrace.computeIfAbsent(uuid, k -> java.util.Collections.synchronizedList(new ArrayList<>())).add(label);
    }

    private void handlePluginMessage(UUID uuid, String channel, byte[] data) {
        if (channel == null || channel.isBlank()) {
            return;
        }
        String normChannel = channel.toLowerCase(Locale.ROOT);
        PlayerProfile profile = plugin.getOrCreateProfile(uuid);

        if ("minecraft:brand".equals(normChannel) || "mc|brand".equals(normChannel)) {
            String brand = decodeVarIntString(data);
            if (!brand.isBlank()) {
                plugin.getPlayerBrands().put(uuid, brand);
            }
            profile.addChannel(normChannel, false);
            return;
        }

        if ("minecraft:register".equals(normChannel) || "register".equals(normChannel)) {
            profile.setInitialChannelsRegistered(true);
            String payload = new String(data == null ? new byte[0] : data, StandardCharsets.UTF_8);
            for (String ch : payload.split("\0")) {
                if (!ch.isBlank()) {
                    String lower = ch.trim().toLowerCase(Locale.ROOT);
                    boolean filtered = !plugin.getConfigManager().getVanillaAllowedChannels().contains(lower);
                    profile.addChannel(lower, filtered);
                }
            }
            return;
        }

        boolean filtered = !plugin.getConfigManager().getVanillaAllowedChannels().contains(normChannel);
        profile.addChannel(normChannel, filtered);

        // Forward client-specific channels (Badlion, Lunar Apollo, Feather, LabyMod) to ClientApiHookManager
        if (plugin.getClientApiHookManager() != null) {
            plugin.getClientApiHookManager().handleChannelPayload(uuid, normChannel, data);
        }
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onLogin(PlayerLoginEvent event) {
        String host = event.getHostname();
        if (host != null && !host.isBlank()) {
            PlayerProfile profile = plugin.getOrCreateProfile(event.getPlayer().getUniqueId());
            profile.setVirtualHost(host);
        }
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onJoin(PlayerJoinEvent event) {
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        PlayerProfile profile = plugin.getOrCreateProfile(uuid);

        plugin.getSurgeGuardManager().recordJoin();
        if (profile.getVirtualHost() == null) {
            String fromHs = pendingVirtualHostByName.remove(player.getName().toLowerCase(Locale.ROOT));
            if (fromHs != null) {
                profile.setVirtualHost(fromHs);
            }
        }
        if (player.getClientBrandName() != null && !player.getClientBrandName().isBlank()) {
            plugin.getPlayerBrands().putIfAbsent(uuid, player.getClientBrandName());
        }
        plugin.getPlayerVersions().put(uuid, detectProtocolVersionLabel(player));
        if (player.locale() != null) {
            plugin.getPlayerLocales().putIfAbsent(uuid, player.locale().toString());
        }

        // Attach TCP handshake RTT & passive OS fingerprint
        if (plugin.getProxyDetectionManager() != null) {
            plugin.getProxyDetectionManager().attachHandshakeRtt(player);
        }
        if (plugin.getOsDetectorService() != null) {
            plugin.getOsDetectorService().detectOs(player);
        }
        if (plugin.getActiveReconScanner() != null) {
            plugin.getActiveReconScanner().scanOnTrigger(player, "JOIN");
        }

        if (plugin.getProbeFreezeManager() != null && plugin.getProbeFreezeManager().isEnabled()) {
            plugin.getProbeFreezeManager().freeze(player);
        }

        long delayTicks = Math.max(20L, plugin.getConfigManager().getDelayInSeconds() * 20L);
        SchedulerUtil.runEntityDelayed(plugin, player, () -> {
            if (!player.isOnline() || plugin.isBypassed(uuid)) {
                return;
            }
            evaluatePlayerChecks(player);
            if (!plugin.getSurgeGuardManager().isSurgeActive()) {
                if (plugin.getTranslationProbeManager() != null) {
                    plugin.getTranslationProbeManager().runAllModProbes(player, null);
                }
                Runnable runFollowUpRpProbes = () -> {
                    if (!player.isOnline()) return;
                    boolean startedAny = false;
                    if (plugin.getAssetProbeListener() != null && plugin.getConfigManager().isAssetProbeEnabled()) {
                        plugin.getAssetProbeListener().startProbes(player);
                        startedAny = true;
                    } else if (plugin.getKeySpoofRpProbeManager() != null && plugin.getKeySpoofRpProbeManager().isAvailable()) {
                        plugin.getKeySpoofRpProbeManager().startProbe(player, null);
                        startedAny = true;
                    }
                    if (plugin.getIdentityLinkerManager() != null && plugin.getIdentityLinkerManager().isEnabled()) {
                        plugin.getIdentityLinkerManager().startProbe(player);
                        startedAny = true;
                    }
                    if (!startedAny && plugin.getProbeFreezeManager() != null) {
                        plugin.getProbeFreezeManager().tryUnfreezeIfClear(player);
                    }
                };
                if (plugin.getResourcePackSpoofDetector() != null && plugin.getResourcePackSpoofDetector().isAvailable()) {
                    SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                        if (player.isOnline()) {
                            plugin.getResourcePackSpoofDetector().startCheck(player, null, runFollowUpRpProbes);
                        }
                    }, 30L);
                } else {
                    SchedulerUtil.runEntityDelayed(plugin, player, runFollowUpRpProbes, 30L);
                }
            }
        }, delayTicks);
    }

    public void evaluatePlayerChecks(Player player) {
        if (player == null || !player.isOnline()) {
            return;
        }
        UUID uuid = player.getUniqueId();
        ConfigManager cfg = plugin.getConfigManager();
        PlayerProfile profile = plugin.getOrCreateProfile(uuid);

        String brand = plugin.getPlayerBrand(player);
        Set<String> channels = profile.getChannels();
        boolean bedrock = plugin.isBedrock(player);

        // 1. Virtual host check
        if (cfg.getBlockedVirtualHostRule().isEnabled() && profile.getVirtualHost() != null) {
            String hostLower = profile.getVirtualHost().toLowerCase(Locale.ROOT);
            for (String blocked : cfg.getBlockedVirtualHosts()) {
                if (hostLower.contains(blocked)) {
                    plugin.flagPlayer(player, ViolationType.BLOCKED_VIRTUAL_HOST, "Connected via blocked virtual host: " + profile.getVirtualHost());
                    break;
                }
            }
        }

        // 2. Geyser spoof check
        if (cfg.getGeyserSpoofRule().isEnabled() && brand != null && brand.toLowerCase(Locale.ROOT).contains("geyser") && !bedrock) {
            plugin.flagPlayer(player, ViolationType.GEYSER_SPOOF, "Claimed Geyser brand without Floodgate/Bedrock session");
        }

        // 3. No brand check
        if (cfg.getNoBrandRule().isEnabled() && (brand == null || brand.isBlank()) && !bedrock) {
            plugin.flagPlayer(player, ViolationType.NO_BRAND, "No client brand received after join delay");
        }

        // 4. Vanilla spoof check (claims vanilla but registers non-vanilla channels)
        if (cfg.getVanillaSpoofRule().isEnabled() && brand != null && "vanilla".equalsIgnoreCase(brand.trim())) {
            List<String> extra = new ArrayList<>();
            for (String ch : channels) {
                if (!cfg.getVanillaAllowedChannels().contains(ch.toLowerCase(Locale.ROOT))) {
                    extra.add(ch);
                }
            }
            if (!extra.isEmpty()) {
                plugin.flagPlayer(player, ViolationType.VANILLA_WITH_CHANNELS, "Vanilla brand with extra channels: " + String.join(", ", extra));
            }
        }

        // 5. Blocked channels check
        if (cfg.getBlockedChannelRule().isEnabled()) {
            for (String ch : channels) {
                if (cfg.getBlockedChannels().contains(ch.toLowerCase(Locale.ROOT))) {
                    plugin.flagPlayer(player, ViolationType.BLOCKED_CHANNEL, "Blocked plugin channel registered: " + ch);
                }
            }
        }

        // 6. Channel whitelist check
        if (cfg.getChannelWhitelistRule().isEnabled() && !cfg.getWhitelistedChannels().isEmpty()) {
            for (String ch : channels) {
                if (!cfg.getWhitelistedChannels().contains(ch.toLowerCase(Locale.ROOT))) {
                    plugin.flagPlayer(player, ViolationType.CHANNEL_WHITELIST, "Non-whitelisted plugin channel: " + ch);
                }
            }
        }

        // 7. Brand rule matching (required channels, blocked channels, allowed/unknown brand)
        if (brand != null && !brand.isBlank()) {
            String lowerBrand = brand.toLowerCase(Locale.ROOT);
            BrandRuleConfig matched = null;
            for (BrandRuleConfig rule : cfg.getBrandRules().values()) {
                if (!rule.isEnabled()) continue;
                for (String m : rule.getBrandMatchers()) {
                    if (lowerBrand.contains(m.toLowerCase(Locale.ROOT))) {
                        matched = rule;
                        break;
                    }
                }
                if (matched != null) break;
            }
            if (matched == null) {
                if (cfg.getUnknownBrandRule().isEnabled()) {
                    plugin.flagPlayer(player, ViolationType.UNKNOWN_BRAND, "Unknown client brand: " + brand);
                }
            } else {
                if (!matched.isAllowed()) {
                    plugin.flagPlayer(player, ViolationType.CLIENT_BRAND, "Disallowed client brand: " + brand);
                }
                for (String req : matched.getRequiredChannels()) {
                    if (!channels.contains(req.toLowerCase(Locale.ROOT))) {
                        plugin.flagPlayer(player, ViolationType.MISSING_REQUIRED_CHANNELS,
                            "Brand '" + matched.getId() + "' missing required channel: " + req);
                    }
                }
                for (String blk : matched.getBlockedChannels()) {
                    if (channels.contains(blk.toLowerCase(Locale.ROOT))) {
                        plugin.flagPlayer(player, ViolationType.BLOCKED_CHANNEL,
                            "Brand '" + matched.getId() + "' registered forbidden channel: " + blk);
                    }
                }
            }
        }
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        UUID uuid = event.getPlayer().getUniqueId();
        configPacketTrace.remove(uuid);
        if (plugin.getProxyDetectionManager() != null) {
            plugin.getProxyDetectionManager().clearPlayer(uuid);
        }
    }

    private String detectProtocolVersionLabel(Player player) {
        try {
            var user = com.github.retrooper.packetevents.PacketEvents.getAPI().getPlayerManager().getUser(player);
            if (user != null && user.getClientVersion() != null) {
                return user.getClientVersion().getReleaseName();
            }
        } catch (Throwable ignored) {
        }
        return String.valueOf(player.getProtocolVersion());
    }

    private static String decodeVarIntString(byte[] data) {
        if (data == null || data.length == 0) {
            return "";
        }
        int idx = 0;
        int len = 0;
        int shift = 0;
        while (idx < data.length && idx < 5) {
            byte b = data[idx++];
            len |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0) break;
            shift += 7;
        }
        if (len > 0 && idx + len <= data.length) {
            return new String(data, idx, len, StandardCharsets.UTF_8).trim();
        }
        return new String(data, StandardCharsets.UTF_8).trim();
    }
}
