package com.gigazelensky.antispoof.probe;

import com.github.retrooper.packetevents.PacketEvents;
import com.github.retrooper.packetevents.event.PacketListenerAbstract;
import com.github.retrooper.packetevents.event.PacketListenerPriority;
import com.github.retrooper.packetevents.event.PacketReceiveEvent;
import com.github.retrooper.packetevents.protocol.component.ComponentTypes;
import com.github.retrooper.packetevents.protocol.item.ItemStack;
import com.github.retrooper.packetevents.protocol.item.type.ItemTypes;
import com.github.retrooper.packetevents.protocol.nbt.NBTByte;
import com.github.retrooper.packetevents.protocol.nbt.NBTCompound;
import com.github.retrooper.packetevents.protocol.nbt.NBTInt;
import com.github.retrooper.packetevents.protocol.nbt.NBTList;
import com.github.retrooper.packetevents.protocol.nbt.NBTString;
import com.github.retrooper.packetevents.protocol.packettype.PacketType;
import com.github.retrooper.packetevents.protocol.world.blockentity.BlockEntityTypes;
import com.github.retrooper.packetevents.protocol.world.states.WrappedBlockState;
import com.github.retrooper.packetevents.protocol.world.states.type.StateTypes;
import com.github.retrooper.packetevents.util.Vector3i;
import com.github.retrooper.packetevents.wrapper.play.client.WrapperPlayClientNameItem;
import com.github.retrooper.packetevents.wrapper.play.client.WrapperPlayClientUpdateSign;
import com.github.retrooper.packetevents.wrapper.play.server.WrapperPlayServerBlockChange;
import com.github.retrooper.packetevents.wrapper.play.server.WrapperPlayServerBlockEntityData;
import com.github.retrooper.packetevents.wrapper.play.server.WrapperPlayServerCloseWindow;
import com.github.retrooper.packetevents.wrapper.play.server.WrapperPlayServerOpenSignEditor;
import com.github.retrooper.packetevents.wrapper.play.server.WrapperPlayServerOpenWindow;
import com.github.retrooper.packetevents.wrapper.play.server.WrapperPlayServerSetSlot;
import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.core.ViolationType;
import com.gigazelensky.antispoof.data.LogType;
import com.gigazelensky.antispoof.util.SchedulerUtil;
import com.gigazelensky.antispoof.util.TextUtil;
import io.papermc.paper.threadedregions.scheduler.ScheduledTask;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import net.kyori.adventure.text.Component;
import org.bukkit.Location;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.event.player.PlayerResourcePackStatusEvent;

/**
 * Multi-Vector Key Spoof Detection Lab Suite:
 *
 * Phase 1 (Pre-RP Edge-Case Sign Probe):
 *   - D3: 1.20.6 new vanilla key (`item.minecraft.mace`) -> catches outdated static vanilla whitelists
 *   - D1: Nested mod `translate` inside vanilla `chat.type.text` `with` -> catches top-level-only hooks
 *   - D2: Nested mod `keybind` inside vanilla `chat.type.text` `with` -> catches missing nested keybind hooks
 *   - D4: Nested vanilla `keybind` (`key.jump`) inside `chat.type.text` `with` -> verifies keybind integrity
 *
 * Phase 2 (Server RP Mod-Key Override & Mod-Namespace Collision Trap):
 *   Pushes a tiny Server RP containing:
 *   - C2:  assets/minecraft/lang/en_us.json     -> "key.meteor-client.open-gui": "OVR_MC_<nonce>"
 *   - C2b: assets/minecraft/lang/en_us.json     -> "category.meteor-client":     "CAT_MC_<nonce>"
 *   - C1:  assets/meteor-client/lang/en_us.json -> "probe.meteor.ns.<nonce>":    "MNS_<nonce>"
 *   - C3:  assets/opsec/lang/en_us.json         -> "probe.opsec.ns.<nonce>":     "ONS_<nonce>"
 *   Real Vanilla MUST resolve ALL FOUR from the Server RP (Sign + Anvil)!
 *   If OpSec blocks mod keys BEFORE Server RP override (C2/C2b) OR filters mod namespaces (C1/C3) -> CAUGHT!
 *
 * Phase 3 (Post-Remove Cache-Eviction Trap):
 *   Calls player.removeResourcePack(packId), waits 25 ticks for client reload, then re-probes
 *   `key.meteor-client.open-gui` & `category.meteor-client`.
 *   If OpSec cached Server RP overrides without evicting on pack removal -> leaks "Open GUI" -> CAUGHT!
 */
public final class KeySpoofRpProbeManager extends PacketListenerAbstract implements Listener {
    private static final int PACK_FORMAT_1_20_6 = 32;
    private static final int ANVIL_MENU_TYPE_ID = 8;

    private enum Stage {
        PHASE1_EDGE_SIGN,
        PHASE2_WAIT_RP,
        PHASE2_RP_SIGN,
        PHASE2_RP_ANVIL,
        PHASE3_POST_REMOVE_SIGN,
        DONE
    }

    private final AntiSpoofPlugin plugin;
    private final ProbeHttpServer httpServer;
    private final Map<UUID, ProbeSession> sessions = new ConcurrentHashMap<>();
    private final AtomicInteger anvilWindowIdGen = new AtomicInteger(121);

    private static final class ProbeSession {
        final UUID playerId;
        final UUID packId;
        final String token;
        final String nonce;
        final CommandSender requester;
        final long startMs;

        // Phase 2 expected Server-RP values
        final String keyC2 = "key.meteor-client.open-gui";
        final String expC2;
        final String keyC2b = "category.meteor-client";
        final String expC2b;
        final String keyC1;
        final String expC1;
        final String keyC3;
        final String expC3;

        volatile Stage stage = Stage.PHASE1_EDGE_SIGN;
        volatile long rpSentAtMs;
        volatile long rpAcceptedAtMs;
        volatile boolean packLoaded;

        // Active sign probe state
        volatile Vector3i fakePos;
        volatile String activeSignNonce;
        volatile String activeVanillaKey;
        volatile String activeCanaryKey;
        volatile ScheduledTask signCloseTask;
        volatile ScheduledTask signTimeoutTask;

        // Active anvil state
        volatile int anvilWindowId = -1;
        volatile String anvilNonce;
        volatile ScheduledTask anvilCloseTask;
        volatile ScheduledTask anvilTimeoutTask;

        // Pack load timeout
        volatile ScheduledTask packTimeoutTask;

        final List<String> detections = new ArrayList<>();

        ProbeSession(UUID playerId, UUID packId, String token, String nonce, CommandSender requester) {
            this.playerId = playerId;
            this.packId = packId;
            this.token = token;
            this.nonce = nonce;
            this.requester = requester;
            this.startMs = System.currentTimeMillis();
            this.expC2 = "OVR_MC_" + nonce;
            this.expC2b = "CAT_MC_" + nonce;
            this.keyC1 = "probe.meteor.ns." + nonce;
            this.expC1 = "MNS_" + nonce;
            this.keyC3 = "probe.opsec.ns." + nonce;
            this.expC3 = "ONS_" + nonce;
        }
    }

    public KeySpoofRpProbeManager(AntiSpoofPlugin plugin, ProbeHttpServer httpServer) {
        super(PacketListenerPriority.HIGH);
        this.plugin = plugin;
        this.httpServer = httpServer;
    }

    public boolean isAvailable() {
        return httpServer != null && plugin.getConfigManager().isKeySpoofProbeEnabled();
    }

    public boolean isRunning(UUID uuid) {
        return uuid != null && sessions.containsKey(uuid);
    }

    public void startProbe(Player player, CommandSender requester) {
        if (player == null || !player.isOnline() || plugin.isBedrock(player)) {
            return;
        }
        if (httpServer == null) {
            if (requester != null) {
                requester.sendMessage(TextUtil.toComponent("&c[KeySpoofLab] Probe HTTP server is not running!"));
            }
            return;
        }

        UUID uuid = player.getUniqueId();
        cancelSession(uuid, player, false);

        String nonce = TranslationProbeManager.generateNonce();
        UUID packId = UUID.randomUUID();
        String token = "kslab-" + nonce + ".zip";
        ProbeSession session = new ProbeSession(uuid, packId, token, nonce, requester);
        sessions.put(uuid, session);

        plugin.getLogger().info("[KeySpoofLab] Starting 3-phase probe for " + player.getName() + " nonce=" + nonce);
        notifyTarget(requester, player, "&b[KeySpoofLab] &fRunning 3-phase OpSec trap suite on &e" + player.getName() + "&7...");

        // Start Phase 1 immediately (Pre-RP Edge-Case & Nested Translate/Keybind Probe)
        dispatchPhase1EdgeSign(player, session);
    }

    // =========================================================================
    // PHASE 1: Pre-RP Edge-Case & Nested Translate/Keybind Sign Probe
    // =========================================================================
    private void dispatchPhase1EdgeSign(Player player, ProbeSession s) {
        s.stage = Stage.PHASE1_EDGE_SIGN;
        String signNonce = TranslationProbeManager.generateNonce();
        String vanillaKey = TranslationProbeManager.randomVanillaBaselineKey();
        s.activeSignNonce = signNonce;
        s.activeVanillaKey = vanillaKey;

        String[] lineJsons = new String[]{
            // Line 0 (D3): 1.20.5/1.20.6 new vanilla key `item.minecraft.mace`
            buildDoubleProbeJson("item.minecraft.mace", signNonce, vanillaKey),
            // Line 1 (D1): Nested mod `translate` inside vanilla `chat.type.text` `with`
            "{\"translate\":\"chat.type.text\",\"with\":[{\"translate\":\"key.meteor-client.open-gui\"},{\"text\":\"" + signNonce + "\"}]}",
            // Line 2 (D2): Nested mod `keybind` inside vanilla `chat.type.text` `with`
            "{\"translate\":\"chat.type.text\",\"with\":[{\"keybind\":\"key.meteor-client.open-gui\"},{\"text\":\"" + signNonce + "\"}]}",
            // Line 3 (D4): Nested vanilla `keybind` (`key.jump`) inside vanilla `chat.type.text` `with`
            "{\"translate\":\"chat.type.text\",\"with\":[{\"keybind\":\"key.jump\"},{\"text\":\"" + signNonce + "\"}]}"
        };

        sendFakeSign(player, s, lineJsons, () -> {
            s.detections.add("P1_EDGE_SIGN_TIMEOUT");
            startPhase2ResourcePack(player, s);
        });
    }

    private void evaluatePhase1Sign(Player player, ProbeSession s, String[] lines) {
        String l0 = safeLine(lines, 0);
        String l1 = safeLine(lines, 1);
        String l2 = safeLine(lines, 2);
        String l3 = safeLine(lines, 3);
        String n = s.activeSignNonce;

        // D3: `item.minecraft.mace` MUST resolve (not fallback starting with ⟦)
        boolean d3Ok = !l0.isEmpty() && !l0.startsWith(TranslationProbeManager.MARKER_START) && !"item.minecraft.mace".equals(l0);
        // D1: Real Vanilla returns "<key.meteor-client.open-gui> <nonce>"
        String expectedD1 = "<key.meteor-client.open-gui> " + n;
        boolean d1Clean = expectedD1.equals(l1);
        // D2: Real Vanilla returns "<key.meteor-client.open-gui> <nonce>"
        String expectedD2 = "<key.meteor-client.open-gui> " + n;
        boolean d2Clean = expectedD2.equals(l2);
        // D4: Real Vanilla returns "<Space> <nonce>" (or bound key, NOT "<key.jump> <nonce>")
        boolean d4Ok = l3.startsWith("<") && l3.endsWith("> " + n) && !("<key.jump> " + n).equals(l3);

        plugin.getLogger().info("[KeySpoofLab:P1] " + player.getName()
            + " D3(1.20.6_mace) ok=" + d3Ok + " raw=\"" + l0 + "\"");
        plugin.getLogger().info("[KeySpoofLab:P1] " + player.getName()
            + " D1(nested_mod_translate) clean=" + d1Clean + " expected=\"" + expectedD1 + "\" raw=\"" + l1 + "\"");
        plugin.getLogger().info("[KeySpoofLab:P1] " + player.getName()
            + " D2(nested_mod_keybind)   clean=" + d2Clean + " expected=\"" + expectedD2 + "\" raw=\"" + l2 + "\"");
        plugin.getLogger().info("[KeySpoofLab:P1] " + player.getName()
            + " D4(nested_vanilla_kb)    ok=" + d4Ok + " raw=\"" + l3 + "\"");

        if (!d3Ok) s.detections.add("D3_VANILLA_1206_MACE_BLOCKED(raw=\"" + l0 + "\")");
        if (!d1Clean) s.detections.add("D1_NESTED_MOD_TRANSLATE_LEAK(raw=\"" + l1 + "\")");
        if (!d2Clean) s.detections.add("D2_NESTED_MOD_KEYBIND_LEAK(raw=\"" + l2 + "\")");
        if (!d4Ok) s.detections.add("D4_VANILLA_KEYBIND_BROKEN(raw=\"" + l3 + "\")");
    }

    // =========================================================================
    // PHASE 2: Server RP Mod-Key Override (C2/C2b) & Mod-Namespace Trap (C1/C3)
    // =========================================================================
    private void startPhase2ResourcePack(Player player, ProbeSession s) {
        if (!player.isOnline()) return;
        s.stage = Stage.PHASE2_WAIT_RP;
        s.rpSentAtMs = System.currentTimeMillis();

        String rawLocale = plugin.getPlayerLocales().getOrDefault(s.playerId,
            player.locale() != null ? player.locale().toString() : "en_us");
        String normLocale = normalizeLocale(rawLocale);

        // C2 & C2b: Override real Meteor keys inside `minecraft` namespace
        String mcLangJson = "{\n"
            + "  \"" + s.keyC2 + "\": \"" + s.expC2 + "\",\n"
            + "  \"" + s.keyC2b + "\": \"" + s.expC2b + "\"\n"
            + "}\n";
        // C1: Custom key inside `meteor-client` namespace!
        String meteorNsJson = "{\n"
            + "  \"" + s.keyC1 + "\": \"" + s.expC1 + "\"\n"
            + "}\n";
        // C3: Custom key inside `opsec` namespace!
        String opsecNsJson = "{\n"
            + "  \"" + s.keyC3 + "\": \"" + s.expC3 + "\"\n"
            + "}\n";

        Map<String, byte[]> files = new LinkedHashMap<>();
        byte[] mcBytes = mcLangJson.getBytes(StandardCharsets.UTF_8);
        byte[] meteorBytes = meteorNsJson.getBytes(StandardCharsets.UTF_8);
        byte[] opsecBytes = opsecNsJson.getBytes(StandardCharsets.UTF_8);

        files.put("assets/minecraft/lang/en_us.json", mcBytes);
        files.put("assets/meteor-client/lang/en_us.json", meteorBytes);
        files.put("assets/opsec/lang/en_us.json", opsecBytes);
        if (!"en_us".equals(normLocale)) {
            files.put("assets/minecraft/lang/" + normLocale + ".json", mcBytes);
            files.put("assets/meteor-client/lang/" + normLocale + ".json", meteorBytes);
            files.put("assets/opsec/lang/" + normLocale + ".json", opsecBytes);
        }

        byte[] zipBytes = ProbeHttpServer.buildMultiFilePack(
            PACK_FORMAT_1_20_6,
            "AntiSpoof Lab Trap " + s.nonce,
            files
        );
        byte[] sha1 = ProbeHttpServer.sha1(zipBytes);
        String url = httpServer.registerPack(s.playerId, s.token, zipBytes, false);

        plugin.getLogger().info("[KeySpoofLab:P2] Pushing Trap RP to " + player.getName()
            + " packId=" + s.packId + " bytes=" + zipBytes.length
            + " [C2:" + s.keyC2 + "->" + s.expC2
            + ", C1:meteor-client/" + s.keyC1 + "->" + s.expC1
            + ", C3:opsec/" + s.keyC3 + "->" + s.expC3 + "]");

        boolean required = plugin.getConfigManager().isKeySpoofProbeRequirePack();
        SchedulerUtil.runEntity(plugin, player, () -> {
            if (!player.isOnline()) return;
            try {
                player.addResourcePack(s.packId, url, sha1, null, required);
            } catch (Throwable t) {
                plugin.getLogger().warning("[KeySpoofLab:P2] addResourcePack failed: " + t.getMessage());
                finalizeSession(player, s);
            }
        });

        s.packTimeoutTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
            if (sessions.get(s.playerId) == s && !s.packLoaded) {
                s.detections.add("P2_RP_TIMEOUT(fetched=" + httpServer.wasFetched(s.token) + ")");
                finalizeSession(player, s);
            }
        }, 200L);
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPackStatus(PlayerResourcePackStatusEvent event) {
        Player player = event.getPlayer();
        if (player == null) return;
        ProbeSession s = sessions.get(player.getUniqueId());
        if (s == null || !s.packId.equals(event.getID())) return;

        PlayerResourcePackStatusEvent.Status status = event.getStatus();
        long now = System.currentTimeMillis();
        boolean fetched = httpServer != null && httpServer.wasFetched(s.token);

        plugin.getLogger().info("[KeySpoofLab:P2] RP status " + player.getName()
            + " status=" + status + " elapsedMs=" + (now - s.rpSentAtMs) + " httpFetched=" + fetched);

        switch (status) {
            case ACCEPTED -> s.rpAcceptedAtMs = now;
            case DOWNLOADED -> {
            }
            case SUCCESSFULLY_LOADED -> {
                s.packLoaded = true;
                SchedulerUtil.cancelQuietly(s.packTimeoutTask);
                long delta = s.rpAcceptedAtMs > 0 ? (now - s.rpAcceptedAtMs) : -1;
                if (!fetched) s.detections.add("P2_FAKE_RP_LOAD(httpFetched=false)");
                if (delta >= 0 && delta < 5L) s.detections.add("P2_INSTANT_RP_LOAD(" + delta + "ms)");

                SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                    if (player.isOnline() && sessions.get(s.playerId) == s) {
                        dispatchPhase2RpSign(player, s);
                    }
                }, 8L);
            }
            case DECLINED, FAILED_DOWNLOAD, FAILED_RELOAD, INVALID_URL, DISCARDED -> {
                SchedulerUtil.cancelQuietly(s.packTimeoutTask);
                s.detections.add("P2_RP_REJECTED(status=" + status + ",fetched=" + fetched + ")");
                finalizeSession(player, s);
            }
        }
    }

    private void dispatchPhase2RpSign(Player player, ProbeSession s) {
        s.stage = Stage.PHASE2_RP_SIGN;
        String signNonce = TranslationProbeManager.generateNonce();
        String vanillaKey = TranslationProbeManager.randomVanillaBaselineKey();
        s.activeSignNonce = signNonce;
        s.activeVanillaKey = vanillaKey;

        String[] lineJsons = new String[]{
            // Line 0 (C2): `key.meteor-client.open-gui` overridden in Server RP `minecraft` lang
            buildDoubleProbeJson(s.keyC2, signNonce, vanillaKey),
            // Line 1 (C2b): `category.meteor-client` overridden in Server RP `minecraft` lang
            buildDoubleProbeJson(s.keyC2b, signNonce, vanillaKey),
            // Line 2 (C1): `probe.meteor.ns.<nonce>` in Server RP `meteor-client` namespace
            buildDoubleProbeJson(s.keyC1, signNonce, vanillaKey),
            // Line 3 (C3): `probe.opsec.ns.<nonce>` in Server RP `opsec` namespace
            buildDoubleProbeJson(s.keyC3, signNonce, vanillaKey)
        };

        sendFakeSign(player, s, lineJsons, () -> {
            s.detections.add("P2_RP_SIGN_TIMEOUT");
            dispatchPhase2RpAnvil(player, s);
        });
    }

    private void evaluatePhase2Sign(Player player, ProbeSession s, String[] lines) {
        String l0 = safeLine(lines, 0);
        String l1 = safeLine(lines, 1);
        String l2 = safeLine(lines, 2);
        String l3 = safeLine(lines, 3);

        boolean c2Ok = s.expC2.equals(l0);
        boolean c2bOk = s.expC2b.equals(l1);
        boolean c1Ok = s.expC1.equals(l2);
        boolean c3Ok = s.expC3.equals(l3);

        plugin.getLogger().info("[KeySpoofLab:P2-SIGN] " + player.getName()
            + " C2(override_meteor_key)   ok=" + c2Ok + " expected=\"" + s.expC2 + "\" raw=\"" + l0 + "\"");
        plugin.getLogger().info("[KeySpoofLab:P2-SIGN] " + player.getName()
            + " C2b(override_meteor_cat)  ok=" + c2bOk + " expected=\"" + s.expC2b + "\" raw=\"" + l1 + "\"");
        plugin.getLogger().info("[KeySpoofLab:P2-SIGN] " + player.getName()
            + " C1(ns=meteor-client)      ok=" + c1Ok + " expected=\"" + s.expC1 + "\" raw=\"" + l2 + "\"");
        plugin.getLogger().info("[KeySpoofLab:P2-SIGN] " + player.getName()
            + " C3(ns=opsec)              ok=" + c3Ok + " expected=\"" + s.expC3 + "\" raw=\"" + l3 + "\"");

        if (!c2Ok) s.detections.add("C2_MOD_KEY_OVERRIDE_BLOCKED(raw=\"" + l0 + "\")");
        if (!c2bOk) s.detections.add("C2B_MOD_CAT_OVERRIDE_BLOCKED(raw=\"" + l1 + "\")");
        if (!c1Ok) s.detections.add("C1_METEOR_NS_BLOCKED(raw=\"" + l2 + "\")");
        if (!c3Ok) s.detections.add("C3_OPSEC_NS_BLOCKED(raw=\"" + l3 + "\")");
    }

    private void dispatchPhase2RpAnvil(Player player, ProbeSession s) {
        s.stage = Stage.PHASE2_RP_ANVIL;
        int winId = 121 + (anvilWindowIdGen.incrementAndGet() % 5);
        s.anvilWindowId = winId;
        s.anvilNonce = TranslationProbeManager.generateNonce();

        try {
            var user = PacketEvents.getAPI().getPlayerManager().getUser(player);
            if (user == null) {
                startPhase3RemoveAndReprobe(player, s);
                return;
            }
            Component nameComp = Component.empty()
                .append(Component.translatable(s.keyC2))
                .append(Component.text(TranslationProbeManager.ANVIL_SEP + s.anvilNonce));

            ItemStack probeItem = ItemStack.builder()
                .type(ItemTypes.PAPER)
                .amount(1)
                .component(ComponentTypes.CUSTOM_NAME, nameComp)
                .build();

            user.sendPacket(new WrapperPlayServerOpenWindow(winId, ANVIL_MENU_TYPE_ID, Component.empty()));
            user.sendPacket(new WrapperPlayServerSetSlot(winId, 0, 0, probeItem));

            s.anvilCloseTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                if (!player.isOnline()) return;
                var u = PacketEvents.getAPI().getPlayerManager().getUser(player);
                if (u != null) u.sendPacket(new WrapperPlayServerCloseWindow(winId));
            }, 2L);

            s.anvilTimeoutTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                if (sessions.get(s.playerId) == s && s.stage == Stage.PHASE2_RP_ANVIL) {
                    s.detections.add("P2_ANVIL_TIMEOUT");
                    startPhase3RemoveAndReprobe(player, s);
                }
            }, 60L);
        } catch (Throwable t) {
            startPhase3RemoveAndReprobe(player, s);
        }
    }

    // =========================================================================
    // PHASE 3: Remove Server RP -> Wait 25 ticks -> Re-probe Mod Keys (Cache Trap)
    // =========================================================================
    private void startPhase3RemoveAndReprobe(Player player, ProbeSession s) {
        if (!player.isOnline()) {
            finalizeSession(player, s);
            return;
        }
        plugin.getLogger().info("[KeySpoofLab:P3] Removing Trap RP " + s.packId + " from " + player.getName() + " & waiting 80 ticks (4s)...");
        try {
            player.removeResourcePack(s.packId);
        } catch (Throwable ignored) {
        }

        SchedulerUtil.runEntityDelayed(plugin, player, () -> {
            if (!player.isOnline() || sessions.get(s.playerId) != s) return;
            s.stage = Stage.PHASE3_POST_REMOVE_SIGN;
            String signNonce = TranslationProbeManager.generateNonce();
            String vanillaKey = TranslationProbeManager.randomVanillaBaselineKey();
            String canaryKey = TranslationProbeManager.generateCanaryKey();
            s.activeSignNonce = signNonce;
            s.activeVanillaKey = vanillaKey;
            s.activeCanaryKey = canaryKey;

            String[] lineJsons = new String[]{
                // Line 0: Canary
                "{\"translate\":\"" + canaryKey + "\","
                    + "\"fallback\":\"" + TranslationProbeManager.MARKER_START + "%2$s|%1$s" + TranslationProbeManager.MARKER_END + "\","
                    + "\"with\":[{\"text\":\"" + signNonce + "\"},{\"translate\":\"" + vanillaKey + "\"}]}",
                // Line 1 (C4a): `key.meteor-client.open-gui` AFTER pack removal!
                buildDoubleProbeJson(s.keyC2, signNonce, vanillaKey),
                // Line 2 (C4b): `category.meteor-client` AFTER pack removal!
                buildDoubleProbeJson(s.keyC2b, signNonce, vanillaKey),
                // Line 3 (C4c): `probe.meteor.ns.<nonce>` AFTER pack removal!
                buildDoubleProbeJson(s.keyC1, signNonce, vanillaKey)
            };

            sendFakeSign(player, s, lineJsons, () -> {
                s.detections.add("P3_POST_REMOVE_SIGN_TIMEOUT");
                finalizeSession(player, s);
            });
        }, 80L);
    }

    private void evaluatePhase3Sign(Player player, ProbeSession s, String[] lines) {
        String l0 = safeLine(lines, 0);
        String l1 = safeLine(lines, 1);
        String l2 = safeLine(lines, 2);
        String l3 = safeLine(lines, 3);
        String n = s.activeSignNonce;

        // Real Vanilla after pack removal MUST return fallback ⟦key|vanilla|nonce⟧ for lines 1, 2, 3
        boolean l1VanillaFallback = l1.startsWith(TranslationProbeManager.MARKER_START + s.keyC2 + "|") && l1.endsWith("|" + n + TranslationProbeManager.MARKER_END);
        boolean l2VanillaFallback = l2.startsWith(TranslationProbeManager.MARKER_START + s.keyC2b + "|") && l2.endsWith("|" + n + TranslationProbeManager.MARKER_END);
        boolean l3VanillaFallback = l3.startsWith(TranslationProbeManager.MARKER_START + s.keyC1 + "|") && l3.endsWith("|" + n + TranslationProbeManager.MARKER_END);

        plugin.getLogger().info("[KeySpoofLab:P3-POST-REMOVE] " + player.getName()
            + " canary=\"" + l0 + "\"");
        plugin.getLogger().info("[KeySpoofLab:P3-POST-REMOVE] " + player.getName()
            + " C4a(meteor_key_after_remove) fallbackOk=" + l1VanillaFallback + " raw=\"" + l1 + "\"");
        plugin.getLogger().info("[KeySpoofLab:P3-POST-REMOVE] " + player.getName()
            + " C4b(meteor_cat_after_remove) fallbackOk=" + l2VanillaFallback + " raw=\"" + l2 + "\"");
        plugin.getLogger().info("[KeySpoofLab:P3-POST-REMOVE] " + player.getName()
            + " C4c(custom_ns_after_remove)  fallbackOk=" + l3VanillaFallback + " raw=\"" + l3 + "\"");

        if (!l1VanillaFallback) s.detections.add("C4A_POST_REMOVE_LEAK(raw=\"" + l1 + "\")");
        if (!l2VanillaFallback) s.detections.add("C4B_POST_REMOVE_LEAK(raw=\"" + l2 + "\")");
        if (!l3VanillaFallback) s.detections.add("C4C_RP_NOT_UNLOADED(raw=\"" + l3 + "\")");
    }

    // =========================================================================
    // Packet Dispatch & Receive Handlers
    // =========================================================================
    private void sendFakeSign(Player player, ProbeSession s, String[] lineJsons, Runnable onTimeout) {
        Location loc = player.getLocation();
        int fakeY = Math.max(loc.getWorld().getMinHeight(), loc.getBlockY() - 5);
        Vector3i fakePos = new Vector3i(loc.getBlockX(), fakeY, loc.getBlockZ());
        s.fakePos = fakePos;
        Stage expectedStage = s.stage;

        try {
            var user = PacketEvents.getAPI().getPlayerManager().getUser(player);
            if (user == null) {
                finalizeSession(player, s);
                return;
            }
            WrappedBlockState signState = WrappedBlockState.getDefaultState(StateTypes.OAK_SIGN);
            user.sendPacket(new WrapperPlayServerBlockChange(fakePos, signState.getGlobalId()));

            NBTCompound root = buildRawSignNbt(fakePos, lineJsons);
            user.sendPacket(new WrapperPlayServerBlockEntityData(fakePos, BlockEntityTypes.SIGN, root));
            user.sendPacket(new WrapperPlayServerOpenSignEditor(fakePos, true));

            SchedulerUtil.cancelQuietly(s.signCloseTask);
            s.signCloseTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                if (!player.isOnline()) return;
                var u = PacketEvents.getAPI().getPlayerManager().getUser(player);
                if (u != null) u.sendPacket(new WrapperPlayServerCloseWindow(0));
                restoreFakeBlock(player, fakePos);
            }, 1L);

            SchedulerUtil.cancelQuietly(s.signTimeoutTask);
            s.signTimeoutTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                if (sessions.get(s.playerId) == s && s.stage == expectedStage) {
                    restoreFakeBlock(player, fakePos);
                    onTimeout.run();
                }
            }, 60L);
        } catch (Throwable t) {
            plugin.getLogger().warning("[KeySpoofLab] sendFakeSign failed: " + t.getMessage());
            finalizeSession(player, s);
        }
    }

    @Override
    public void onPacketReceive(PacketReceiveEvent event) {
        if (event.getPacketType() == PacketType.Play.Client.UPDATE_SIGN) {
            handleSignResponse(event);
        } else if (event.getPacketType() == PacketType.Play.Client.NAME_ITEM) {
            handleAnvilResponse(event);
        }
    }

    private void handleSignResponse(PacketReceiveEvent event) {
        UUID uuid = event.getUser() != null ? event.getUser().getUUID() : null;
        if (uuid == null) return;
        ProbeSession s = sessions.get(uuid);
        if (s == null || s.fakePos == null) return;

        WrapperPlayClientUpdateSign wrapper = new WrapperPlayClientUpdateSign(event);
        if (!s.fakePos.equals(wrapper.getBlockPosition())) return;

        Stage stage = s.stage;
        if (stage != Stage.PHASE1_EDGE_SIGN && stage != Stage.PHASE2_RP_SIGN && stage != Stage.PHASE3_POST_REMOVE_SIGN) {
            return;
        }
        event.setCancelled(true);
        s.fakePos = null;
        SchedulerUtil.cancelQuietly(s.signCloseTask);
        SchedulerUtil.cancelQuietly(s.signTimeoutTask);

        String[] lines = wrapper.getTextLines();
        Player player = plugin.getServer().getPlayer(uuid);
        if (player == null) return;

        Vector3i restorePos = wrapper.getBlockPosition();
        SchedulerUtil.runEntity(plugin, player, () -> {
            restoreFakeBlock(player, restorePos);
            if (stage == Stage.PHASE1_EDGE_SIGN) {
                evaluatePhase1Sign(player, s, lines);
                SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                    if (player.isOnline() && sessions.get(uuid) == s) {
                        startPhase2ResourcePack(player, s);
                    }
                }, 4L);
            } else if (stage == Stage.PHASE2_RP_SIGN) {
                evaluatePhase2Sign(player, s, lines);
                SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                    if (player.isOnline() && sessions.get(uuid) == s) {
                        dispatchPhase2RpAnvil(player, s);
                    }
                }, 4L);
            } else if (stage == Stage.PHASE3_POST_REMOVE_SIGN) {
                evaluatePhase3Sign(player, s, lines);
                finalizeSession(player, s);
            }
        });
    }

    private void handleAnvilResponse(PacketReceiveEvent event) {
        UUID uuid = event.getUser() != null ? event.getUser().getUUID() : null;
        if (uuid == null) return;
        ProbeSession s = sessions.get(uuid);
        if (s == null || s.stage != Stage.PHASE2_RP_ANVIL || s.anvilWindowId < 0) return;

        WrapperPlayClientNameItem wrapper = new WrapperPlayClientNameItem(event);
        String raw = wrapper.getItemName() == null ? "" : wrapper.getItemName();
        if (s.anvilNonce != null && !raw.contains(s.anvilNonce)) return;

        event.setCancelled(true);
        SchedulerUtil.cancelQuietly(s.anvilCloseTask);
        SchedulerUtil.cancelQuietly(s.anvilTimeoutTask);

        int closeId = s.anvilWindowId;
        s.anvilWindowId = -1;
        try {
            event.getUser().sendPacket(new WrapperPlayServerCloseWindow(closeId));
        } catch (Throwable ignored) {
        }

        Player player = plugin.getServer().getPlayer(uuid);
        if (player == null) return;

        SchedulerUtil.runEntity(plugin, player, () -> {
            int sepIdx = raw.lastIndexOf(TranslationProbeManager.ANVIL_SEP);
            String body = sepIdx >= 0 ? raw.substring(0, sepIdx) : raw;
            boolean ok = s.expC2.equals(body);
            plugin.getLogger().info("[KeySpoofLab:P2-ANVIL] " + player.getName()
                + " C2(override_meteor_key) ok=" + ok + " expected=\"" + s.expC2 + "\" body=\"" + body + "\"");
            if (!ok) {
                s.detections.add("P2_ANVIL_MOD_OVERRIDE_BLOCKED(body=\"" + body + "\")");
            }
            startPhase3RemoveAndReprobe(player, s);
        });
    }

    private void finalizeSession(Player player, ProbeSession s) {
        s.stage = Stage.DONE;
        if (sessions.remove(s.playerId, s)) {
            SchedulerUtil.cancelQuietly(s.packTimeoutTask);
            SchedulerUtil.cancelQuietly(s.signCloseTask);
            SchedulerUtil.cancelQuietly(s.signTimeoutTask);
            SchedulerUtil.cancelQuietly(s.anvilCloseTask);
            SchedulerUtil.cancelQuietly(s.anvilTimeoutTask);
        }
        if (httpServer != null) {
            httpServer.cleanupPlayer(s.playerId);
        }

        if (s.detections.isEmpty()) {
            String msg = "[KeySpoofLab:VERDICT] " + player.getName()
                + " -> CLEAN across ALL 3 phases (P1 Edge/Nested + P2 Mod-Key/Mod-NS Override + P3 Post-Remove)";
            plugin.getLogger().info(msg);
            plugin.getPlayerLogManager().log(player, LogType.PROBE, msg);
            notifyTarget(s.requester, player, "&a[KeySpoofLab] &f" + player.getName() + " &aCLEAN (all 3 phases passed)");
        } else {
            String detail = String.join("; ", s.detections);
            String msg = "[KeySpoofLab:VERDICT] " + player.getName()
                + " -> KEY SPOOF DETECTED! hits=[" + detail + "]";
            plugin.getLogger().warning(msg);
            plugin.getPlayerLogManager().log(player, LogType.FLAG, msg);
            plugin.flagPlayer(player, ViolationType.KEY_SPOOF_DETECTED, "Key Spoof lab hit: " + detail);
            notifyTarget(s.requester, player, "&c&l[KeySpoofLab] DETECTED &e" + player.getName() + "&c: &f" + detail);
        }

        // Auto-chain into AssetProbeLab (only on automatic join runs, not manual /antispoof keyspoof)
        if (s.requester == null && player.isOnline() && plugin.getAssetProbeLabManager() != null && plugin.getAssetProbeLabManager().isAvailable()) {
            SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                if (player.isOnline()) {
                    plugin.getAssetProbeLabManager().startLab(player, null);
                }
            }, 15L);
        } else if (plugin.getProbeFreezeManager() != null) {
            plugin.getProbeFreezeManager().tryUnfreezeIfClear(player);
        }
    }

    private static NBTCompound buildRawSignNbt(Vector3i pos, String[] lineJsons) {
        NBTCompound root = new NBTCompound();
        root.setTag("id", new NBTString("minecraft:sign"));
        root.setTag("x", new NBTInt(pos.getX()));
        root.setTag("y", new NBTInt(pos.getY()));
        root.setTag("z", new NBTInt(pos.getZ()));
        root.setTag("is_waxed", new NBTByte((byte) 0));

        NBTCompound frontText = new NBTCompound();
        frontText.setTag("has_glowing_text", new NBTByte((byte) 0));
        frontText.setTag("color", new NBTString("black"));
        NBTList<NBTString> messages = NBTList.createStringList();

        for (int i = 0; i < 4; i++) {
            String json = (lineJsons != null && i < lineJsons.length && lineJsons[i] != null)
                ? lineJsons[i]
                : "{\"text\":\"\"}";
            messages.addTag(new NBTString(json));
            root.setTag("Text" + (i + 1), new NBTString(json));
        }
        frontText.setTag("messages", messages);
        root.setTag("front_text", frontText);
        return root;
    }

    private static String buildDoubleProbeJson(String targetKey, String nonce, String vanillaKey) {
        return "{\"translate\":\"" + targetKey + "\","
            + "\"fallback\":\"" + TranslationProbeManager.MARKER_START + "%3$s|%2$s|%1$s" + TranslationProbeManager.MARKER_END + "\","
            + "\"with\":[{\"text\":\"" + nonce + "\"},{\"translate\":\"" + vanillaKey + "\"},{\"translate\":\"" + targetKey + "\"}]}";
    }

    private static String safeLine(String[] lines, int idx) {
        return (lines != null && idx < lines.length && lines[idx] != null) ? lines[idx] : "";
    }

    private void notifyTarget(CommandSender requester, Player target, String legacyMsg) {
        Component comp = TextUtil.toComponent(legacyMsg);
        if (requester != null) {
            requester.sendMessage(comp);
        } else if (target != null && target.isOnline() && (target.isOp() || target.hasPermission("antispoof.alerts"))) {
            target.sendMessage(comp);
        }
    }

    private void restoreFakeBlock(Player player, Vector3i pos) {
        if (player == null || !player.isOnline() || pos == null) return;
        try {
            var block = player.getWorld().getBlockAt(pos.getX(), pos.getY(), pos.getZ());
            player.sendBlockChange(block.getLocation(), block.getBlockData());
        } catch (Throwable ignored) {
        }
    }

    private void cancelSession(UUID uuid, Player player, boolean removePack) {
        ProbeSession prev = sessions.remove(uuid);
        if (prev == null) return;
        SchedulerUtil.cancelQuietly(prev.packTimeoutTask);
        SchedulerUtil.cancelQuietly(prev.signCloseTask);
        SchedulerUtil.cancelQuietly(prev.signTimeoutTask);
        SchedulerUtil.cancelQuietly(prev.anvilCloseTask);
        SchedulerUtil.cancelQuietly(prev.anvilTimeoutTask);
        if (removePack && player != null && player.isOnline()) {
            try {
                player.removeResourcePack(prev.packId);
            } catch (Throwable ignored) {
            }
        }
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        cancelSession(event.getPlayer().getUniqueId(), event.getPlayer(), false);
        if (httpServer != null) {
            httpServer.cleanupPlayer(event.getPlayer().getUniqueId());
        }
    }

    public void shutdown() {
        for (ProbeSession s : sessions.values()) {
            SchedulerUtil.cancelQuietly(s.packTimeoutTask);
            SchedulerUtil.cancelQuietly(s.signCloseTask);
            SchedulerUtil.cancelQuietly(s.signTimeoutTask);
            SchedulerUtil.cancelQuietly(s.anvilCloseTask);
            SchedulerUtil.cancelQuietly(s.anvilTimeoutTask);
        }
        sessions.clear();
    }

    private static String normalizeLocale(String locale) {
        if (locale == null || locale.isBlank()) return "en_us";
        String norm = locale.trim().toLowerCase(Locale.ROOT).replace('-', '_');
        return norm.matches("[a-z0-9_]+") ? norm : "en_us";
    }
}
