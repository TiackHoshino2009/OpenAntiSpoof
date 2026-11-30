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
import com.gigazelensky.antispoof.config.ModProbeRule;
import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.core.ViolationType;
import com.gigazelensky.antispoof.data.LogType;
import com.gigazelensky.antispoof.data.PlayerProfile;
import com.gigazelensky.antispoof.data.ProbeKeyType;
import com.gigazelensky.antispoof.data.ProbeMode;
import com.gigazelensky.antispoof.data.ProbeStatus;
import com.gigazelensky.antispoof.util.SchedulerUtil;
import com.gigazelensky.antispoof.util.TextUtil;
import io.papermc.paper.threadedregions.scheduler.ScheduledTask;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicInteger;
import net.kyori.adventure.text.Component;
import org.bukkit.Location;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerQuitEvent;

/**
 * Exact AntiSpoof 1.5.0 Sign & Anvil translation/keybind probing engine
 * (ported verbatim from IIlIllIIllIIlII.Yl/FP/K/ua and lIlIllIIlIIIlIl.B/U).
 *
 * Anti-OpSec Sign NBT payload (IIlIllIIllIIlII.Yl):
 *   { "translate": "<targetKey>",
 *     "fallback": "⟦%3$s|%2$s|%1$s⟧",
 *     "with": [ {"text": "<nonce8>"}, {"translate": "<vanillaBaseline>"}, {"translate": "<targetKey>"} ] }
 *
 * Canary Sign NBT payload (IIlIllIIllIIlII.Yl with false):
 *   { "translate": "key.antispoof.<rand8>",
 *     "fallback": "⟦%2$s|%1$s⟧",
 *     "with": [ {"text": "<nonce8>"}, {"translate": "<vanillaBaseline>"} ] }
 *
 * Anvil payload (lIlIllIIlIIIlIl.B / U):
 *   {"text":"","extra":[{"translate|keybind":"<key>"},{"text":"\t<nonce8>"}]}
 */
public final class TranslationProbeManager extends PacketListenerAbstract implements Listener {
    public static final String MARKER_START = "\u27E6"; // ⟦
    public static final String MARKER_END = "\u27E7";   // ⟧
    public static final String ANVIL_SEP = "\t";
    public static final String[] BASELINE_VANILLA_KEYS = {
        "gui.stats",
        "selectServer.refresh",
        "itemGroup.combat",
        "narrator.screen.title"
    };
    private static final char[] LOWER_ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789".toCharArray();
    private static final char[] HEX_CHARS = "0123456789abcdef".toCharArray();
    private static final int ANVIL_MENU_TYPE_ID = 8;

    private final AntiSpoofPlugin plugin;
    private final Map<UUID, ActiveSignProbe> activeSignProbes = new ConcurrentHashMap<>();
    private final Map<UUID, ActiveAnvilProbe> activeAnvilProbes = new ConcurrentHashMap<>();
    private final AtomicInteger anvilWindowIdGen = new AtomicInteger(90);

    private static final class ActiveSignProbe {
        final Vector3i fakePos;
        final List<ProbeEntry> entries;
        final String nonce;
        final String vanillaKey;
        final String canaryKey;
        final CommandSender requester;
        final boolean manual;
        final ProbeMode mode;
        ScheduledTask closeTask;
        ScheduledTask timeoutTask;

        ActiveSignProbe(
            Vector3i fakePos,
            List<ProbeEntry> entries,
            String nonce,
            String vanillaKey,
            String canaryKey,
            CommandSender requester,
            boolean manual,
            ProbeMode mode
        ) {
            this.fakePos = fakePos;
            this.entries = entries;
            this.nonce = nonce;
            this.vanillaKey = vanillaKey;
            this.canaryKey = canaryKey;
            this.requester = requester;
            this.manual = manual;
            this.mode = mode;
        }
    }

    private static final class ActiveAnvilProbe {
        final int windowId;
        final ProbeEntry entry;
        final String nonce;
        final CommandSender requester;
        final boolean manual;
        ScheduledTask closeTask;
        ScheduledTask timeoutTask;

        ActiveAnvilProbe(int windowId, ProbeEntry entry, String nonce, CommandSender requester, boolean manual) {
            this.windowId = windowId;
            this.entry = entry;
            this.nonce = nonce;
            this.requester = requester;
            this.manual = manual;
        }
    }

    private record ProbeEntry(String label, String key, ProbeKeyType type, ModProbeRule rule, boolean canary) {
    }

    public TranslationProbeManager(AntiSpoofPlugin plugin) {
        super(PacketListenerPriority.NORMAL);
        this.plugin = plugin;
    }

    /** Generates random non-existent canary key matching IIlIllIIllIIlII.K() ("key.antispoof.<8chars>"). */
    public static String generateCanaryKey() {
        ThreadLocalRandom r = ThreadLocalRandom.current();
        char[] buf = new char[8];
        for (int i = 0; i < 8; i++) {
            buf[i] = LOWER_ALNUM[r.nextInt(LOWER_ALNUM.length)];
        }
        return "key.antispoof." + new String(buf);
    }

    /** Generates 8-char hex nonce matching IIlIllIIllIIlII.ua(). */
    public static String generateNonce() {
        ThreadLocalRandom r = ThreadLocalRandom.current();
        char[] buf = new char[8];
        for (int i = 0; i < 8; i++) {
            buf[i] = HEX_CHARS[r.nextInt(HEX_CHARS.length)];
        }
        return new String(buf);
    }

    public static String randomVanillaBaselineKey() {
        return BASELINE_VANILLA_KEYS[ThreadLocalRandom.current().nextInt(BASELINE_VANILLA_KEYS.length)];
    }

    public void runAllModProbes(Player player, CommandSender requester) {
        if (player == null || !player.isOnline() || plugin.isBedrock(player)) {
            return;
        }
        if (!plugin.getConfigManager().isTranslatableEnabled()) {
            return;
        }
        List<ProbeEntry> modEntries = new ArrayList<>();
        for (ModProbeRule rule : plugin.getConfigManager().getModProbeRules().values()) {
            if (!rule.isEnabled() || rule.getKeys().isEmpty()) {
                continue;
            }
            for (String key : rule.getKeys()) {
                modEntries.add(new ProbeEntry(rule.getLabel(), key, rule.getKeyType(), rule, false));
            }
        }
        if (modEntries.isEmpty()) {
            return;
        }

        // Pack 3 mod keys + 1 canary key per 4-line sign batch (exact IIlIllIIllIIlII batching)
        int batchCount = (int) Math.ceil(modEntries.size() / 3.0);
        for (int b = 0; b < batchCount; b++) {
            int start = b * 3;
            int end = Math.min(modEntries.size(), start + 3);
            String canaryKey = generateCanaryKey();
            List<ProbeEntry> slice = new ArrayList<>(4);
            slice.add(new ProbeEntry("__canary__", canaryKey, ProbeKeyType.TRANSLATE, null, true));
            slice.addAll(modEntries.subList(start, end));

            long delay = b * 4L;
            if (delay == 0L) {
                dispatchSignBatch(player, slice, canaryKey, requester, requester != null);
            } else {
                SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                    if (player.isOnline()) {
                        dispatchSignBatch(player, slice, canaryKey, requester, requester != null);
                    }
                }, delay);
            }
        }

        // Follow with Anvil probe on vanilla baseline + first mod key
        if (plugin.getConfigManager().isAnvilProbeEnabled()) {
            String baselineKey = randomVanillaBaselineKey();
            ProbeEntry anvilBaseline = new ProbeEntry("__baseline__", baselineKey, ProbeKeyType.TRANSLATE, null, false);
            SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                if (player.isOnline()) {
                    dispatchAnvilProbe(player, anvilBaseline, requester, requester != null);
                }
            }, batchCount * 4L + 4L);
        }
    }

    public void sendSingleKeyProbe(Player player, String key, ProbeKeyType type, CommandSender requester) {
        if (player == null || !player.isOnline()) {
            return;
        }
        String canaryKey = generateCanaryKey();
        ProbeEntry canary = new ProbeEntry("__canary__", canaryKey, ProbeKeyType.TRANSLATE, null, true);
        ProbeEntry entry = new ProbeEntry("manual", key, type, null, false);
        dispatchSignBatch(player, List.of(canary, entry), canaryKey, requester, true);
        if (plugin.getConfigManager().isAnvilProbeEnabled()) {
            SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                if (player.isOnline()) {
                    dispatchAnvilProbe(player, entry, requester, true);
                }
            }, 6L);
        }
    }

    public void verifyModLabel(Player player, String label, CommandSender requester) {
        ModProbeRule rule = plugin.getConfigManager().getModProbeRules().get(label);
        if (rule == null) {
            if (requester != null) {
                requester.sendMessage(TextUtil.toComponent("&cUnknown mod probe label: &f" + label));
            }
            return;
        }
        String canaryKey = generateCanaryKey();
        List<ProbeEntry> entries = new ArrayList<>();
        entries.add(new ProbeEntry("__canary__", canaryKey, ProbeKeyType.TRANSLATE, null, true));
        for (String key : rule.getKeys()) {
            entries.add(new ProbeEntry(rule.getLabel(), key, rule.getKeyType(), rule, false));
            if (entries.size() >= 4) break;
        }
        dispatchSignBatch(player, entries, canaryKey, requester, true);
    }

    public void stopProbes(UUID uniqueId) {
        ActiveSignProbe sign = activeSignProbes.remove(uniqueId);
        if (sign != null) {
            SchedulerUtil.cancelQuietly(sign.closeTask);
            SchedulerUtil.cancelQuietly(sign.timeoutTask);
        }
        ActiveAnvilProbe anvil = activeAnvilProbes.remove(uniqueId);
        if (anvil != null) {
            SchedulerUtil.cancelQuietly(anvil.closeTask);
            SchedulerUtil.cancelQuietly(anvil.timeoutTask);
        }
    }

    private void dispatchSignBatch(Player player, List<ProbeEntry> entries, String canaryKey, CommandSender requester, boolean manual) {
        UUID uuid = player.getUniqueId();
        ActiveSignProbe prev = activeSignProbes.remove(uuid);
        if (prev != null) {
            SchedulerUtil.cancelQuietly(prev.closeTask);
            SchedulerUtil.cancelQuietly(prev.timeoutTask);
        }
        PlayerProfile profile = plugin.getOrCreateProfile(uuid);
        profile.setProbeStatus(ProbeStatus.RUNNING);

        Location loc = player.getLocation();
        int fakeY = Math.max(loc.getWorld().getMinHeight(), loc.getBlockY() - 4);
        Vector3i fakePos = new Vector3i(loc.getBlockX(), fakeY, loc.getBlockZ());

        String nonce = generateNonce();
        String vanillaKey = randomVanillaBaselineKey();
        ActiveSignProbe probe = new ActiveSignProbe(
            fakePos, entries, nonce, vanillaKey, canaryKey, requester, manual, plugin.getConfigManager().getDefaultProbeMode()
        );
        activeSignProbes.put(uuid, probe);

        try {
            var user = PacketEvents.getAPI().getPlayerManager().getUser(player);
            if (user == null) {
                activeSignProbes.remove(uuid);
                return;
            }
            WrappedBlockState signState = WrappedBlockState.getDefaultState(StateTypes.OAK_SIGN);
            user.sendPacket(new WrapperPlayServerBlockChange(fakePos, signState.getGlobalId()));

            NBTCompound root = buildOriginalSignProbeNbt(fakePos, entries, nonce, vanillaKey);
            user.sendPacket(new WrapperPlayServerBlockEntityData(fakePos, BlockEntityTypes.SIGN, root));
            user.sendPacket(new WrapperPlayServerOpenSignEditor(fakePos, true));

            probe.closeTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                if (!player.isOnline()) return;
                var u = PacketEvents.getAPI().getPlayerManager().getUser(player);
                if (u != null) {
                    u.sendPacket(new WrapperPlayServerCloseWindow(0));
                }
                restoreFakeBlock(player, fakePos);
            }, 1L);
        } catch (Throwable t) {
            activeSignProbes.remove(uuid);
            if (plugin.getConfigManager().isDebug()) {
                plugin.getLogger().warning("[TranslationProbe] Failed to dispatch sign probe to " + player.getName() + ": " + t.getMessage());
            }
            return;
        }

        long timeoutTicks = plugin.getConfigManager().getProbeTimeoutTicks();
        probe.timeoutTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
            ActiveSignProbe expired = activeSignProbes.remove(uuid);
            if (expired == null || !player.isOnline()) {
                return;
            }
            restoreFakeBlock(player, expired.fakePos);
            profile.setProbeStatus(ProbeStatus.FAILED);
            if (!expired.manual) {
                plugin.flagPlayer(player, ViolationType.TRANSLATE_TIMEOUT_ANY, "Translation sign probe timed out (no UpdateSign response)");
            } else if (expired.requester != null) {
                expired.requester.sendMessage(TextUtil.toComponent("&eSign probe timed out for &f" + player.getName()));
            }
        }, timeoutTicks);
    }

    /**
     * Exact NBT builder matching IIlIllIIllIIlII.Yl(key, nonce, vanillaKey, isDoubleProbe) & FP(key).
     */
    private NBTCompound buildOriginalSignProbeNbt(Vector3i pos, List<ProbeEntry> entries, String nonce, String vanillaKey) {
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
            String json;
            if (i < entries.size()) {
                ProbeEntry e = entries.get(i);
                String escKey = escapeJson(e.key());
                String escNonce = escapeJson(nonce);
                String escVanilla = escapeJson(vanillaKey);
                if (e.type() == ProbeKeyType.KEYBIND) {
                    json = "{\"keybind\":\"" + escKey + "\"}";
                } else if (e.canary()) {
                    // Exact IIlIllIIllIIlII.Yl(canaryKey, nonce, vanillaKey, false)
                    json = "{\"translate\":\"" + escKey + "\","
                        + "\"fallback\":\"" + MARKER_START + "%2$s|%1$s" + MARKER_END + "\","
                        + "\"with\":[{\"text\":\"" + escNonce + "\"},{\"translate\":\"" + escVanilla + "\"}]}";
                } else {
                    // Exact IIlIllIIllIIlII.Yl(modKey, nonce, vanillaKey, true)
                    json = "{\"translate\":\"" + escKey + "\","
                        + "\"fallback\":\"" + MARKER_START + "%3$s|%2$s|%1$s" + MARKER_END + "\","
                        + "\"with\":[{\"text\":\"" + escNonce + "\"},{\"translate\":\"" + escVanilla + "\"},{\"translate\":\"" + escKey + "\"}]}";
                }
            } else {
                json = "{\"text\":\"\"}";
            }
            messages.addTag(new NBTString(json));
            root.setTag("Text" + (i + 1), new NBTString(json));
        }
        frontText.setTag("messages", messages);
        root.setTag("front_text", frontText);
        return root;
    }

    private void dispatchAnvilProbe(Player player, ProbeEntry entry, CommandSender requester, boolean manual) {
        UUID uuid = player.getUniqueId();
        ActiveAnvilProbe prev = activeAnvilProbes.remove(uuid);
        if (prev != null) {
            SchedulerUtil.cancelQuietly(prev.closeTask);
            SchedulerUtil.cancelQuietly(prev.timeoutTask);
        }

        int winId = (anvilWindowIdGen.incrementAndGet() % 30) + 90;
        String nonce = generateNonce();
        ActiveAnvilProbe probe = new ActiveAnvilProbe(winId, entry, nonce, requester, manual);
        activeAnvilProbes.put(uuid, probe);

        try {
            var user = PacketEvents.getAPI().getPlayerManager().getUser(player);
            if (user == null) {
                activeAnvilProbes.remove(uuid);
                return;
            }
            // Exact lIlIllIIlIIIlIl.B / U format: {"text":"","extra":[{"translate|keybind":"<key>"},{"text":"\t<nonce>"}]}
            Component keyComp = entry.type() == ProbeKeyType.KEYBIND
                ? Component.keybind(entry.key())
                : Component.translatable(entry.key());
            Component nameComp = Component.empty().append(keyComp).append(Component.text(ANVIL_SEP + nonce));

            ItemStack probeItem = ItemStack.builder()
                .type(ItemTypes.PAPER)
                .amount(1)
                .component(ComponentTypes.CUSTOM_NAME, nameComp)
                .build();

            user.sendPacket(new WrapperPlayServerOpenWindow(winId, ANVIL_MENU_TYPE_ID, Component.empty()));
            user.sendPacket(new WrapperPlayServerSetSlot(winId, 0, 0, probeItem));

            probe.closeTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                if (!player.isOnline()) return;
                var u = PacketEvents.getAPI().getPlayerManager().getUser(player);
                if (u != null) {
                    u.sendPacket(new WrapperPlayServerCloseWindow(winId));
                }
            }, 2L);
        } catch (Throwable t) {
            activeAnvilProbes.remove(uuid);
            if (plugin.getConfigManager().isDebug()) {
                plugin.getLogger().warning("[AnvilProbe] Failed to dispatch anvil probe to " + player.getName() + ": " + t.getMessage());
            }
            return;
        }

        long timeoutTicks = plugin.getConfigManager().getProbeTimeoutTicks();
        probe.timeoutTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
            ActiveAnvilProbe expired = activeAnvilProbes.remove(uuid);
            if (expired == null || !player.isOnline()) {
                return;
            }
            if (!expired.manual) {
                plugin.flagPlayer(player, ViolationType.ANVIL_TIMEOUT_ANY, "Anvil translation probe timed out (no NameItem response for " + expired.entry.key() + ")");
            } else if (expired.requester != null) {
                expired.requester.sendMessage(TextUtil.toComponent("&eAnvil probe timed out for &f" + player.getName()));
            }
        }, timeoutTicks);
    }

    private void restoreFakeBlock(Player player, Vector3i pos) {
        if (player == null || !player.isOnline()) {
            return;
        }
        try {
            var block = player.getWorld().getBlockAt(pos.getX(), pos.getY(), pos.getZ());
            player.sendBlockChange(block.getLocation(), block.getBlockData());
        } catch (Throwable ignored) {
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
        UUID uuid = event.getUser().getUUID();
        if (uuid == null) {
            return;
        }
        ActiveSignProbe probe = activeSignProbes.get(uuid);
        if (probe == null) {
            return;
        }
        WrapperPlayClientUpdateSign wrapper = new WrapperPlayClientUpdateSign(event);
        if (!probe.fakePos.equals(wrapper.getBlockPosition())) {
            return;
        }
        event.setCancelled(true);
        activeSignProbes.remove(uuid);
        SchedulerUtil.cancelQuietly(probe.closeTask);
        SchedulerUtil.cancelQuietly(probe.timeoutTask);

        String[] lines = wrapper.getTextLines();
        Player player = plugin.getServer().getPlayer(uuid);
        if (player == null) {
            return;
        }
        SchedulerUtil.runEntity(plugin, player, () -> {
            restoreFakeBlock(player, probe.fakePos);
            evaluateOriginalSignLines(player, probe, lines);
        });
    }

    /**
     * Evaluates the fallback+with+nonce AntiSpoof 1.5.0 response:
     * - Canary line MUST equal "⟦<translatedVanilla>|<nonce>⟧" (and translatedVanilla != vanillaKey).
     *   If missing markers, wrong nonce, or unresolved vanilla -> TRANSLATION SPOOF (OpSec / anti-probe mod)!
     * - Mod line (double probe):
     *   - Clean vanilla client: MUST equal "⟦<modKey>|<translatedVanilla>|<nonce>⟧"
     *   - Modded client (unspoofed): returns translated mod string directly (no fallback markers)
     *   - Spoofed client (e.g. OpSec): returns raw "<modKey>" without fallback/nonce, OR mismatched segments!
     */
    private void evaluateOriginalSignLines(Player player, ActiveSignProbe probe, String[] lines) {
        PlayerProfile profile = plugin.getOrCreateProfile(player.getUniqueId());
        Set<String> translated = new LinkedHashSet<>();
        Set<String> missing = new LinkedHashSet<>();
        int maxLen = plugin.getConfigManager().getMaxLineLength();
        String expectedVanillaTranslation = null;

        for (int i = 0; i < probe.entries.size() && i < lines.length; i++) {
            ProbeEntry entry = probe.entries.get(i);
            String raw = lines[i] == null ? "" : lines[i];
            if (raw.length() > maxLen) {
                raw = raw.substring(0, maxLen);
            }

            if (entry.canary()) {
                // Expected vanilla format: ⟦<translatedVanilla>|<nonce>⟧
                String inner = extractBetweenMarkers(raw);
                String[] parts = inner != null ? inner.split("\\|", -1) : new String[0];
                boolean validCanary = inner != null
                    && parts.length == 2
                    && probe.nonce.equals(parts[1])
                    && !parts[0].isEmpty()
                    && !parts[0].equals(probe.vanillaKey);
                if (validCanary) {
                    expectedVanillaTranslation = parts[0];
                }
                if (plugin.getConfigManager().isDebug()) {
                    plugin.getLogger().info("[SignProbe:CANARY] " + player.getName()
                        + " canary=" + entry.key() + " vanilla=" + probe.vanillaKey + " nonce=" + probe.nonce
                        + " raw=\"" + raw + "\" valid=" + validCanary);
                }
                if (!validCanary) {
                    plugin.flagPlayer(player, ViolationType.TRANSLATE_TIMEOUT_ALL,
                        "Translation fallback/canary spoof detected (canary=" + entry.key() + ", raw=\"" + raw + "\")");
                }
                continue;
            }

            if (entry.type() == ProbeKeyType.KEYBIND) {
                boolean resolved = !raw.isEmpty() && !raw.equals(entry.key());
                if (plugin.getConfigManager().isDebug()) {
                    plugin.getLogger().info("[SignProbe:KEYBIND] " + player.getName()
                        + " key=" + entry.key() + " raw=\"" + raw + "\" resolved=" + resolved);
                }
                if (probe.manual && probe.requester != null) {
                    probe.requester.sendMessage(TextUtil.toComponent(
                        "&b[KeybindProbe] &f" + player.getName() + " &7key=&f" + entry.key()
                            + " &7raw=&f" + raw + " &7resolved=" + (resolved ? "&aYES" : "&cNO")
                    ));
                }
                if (resolved) {
                    translated.add(entry.key());
                    recordDetectedMod(player, profile, entry);
                } else {
                    missing.add(entry.key());
                }
                continue;
            }

            // Double-probe mod key:
            // Vanilla without mod MUST return: ⟦<modKey>|<translatedVanilla>|<nonce>⟧
            String inner = extractBetweenMarkers(raw);
            String[] parts = inner != null ? inner.split("\\|", -1) : new String[0];
            boolean validVanillaFallback = inner != null
                && parts.length == 3
                && probe.nonce.equals(parts[2])
                && !parts[1].isEmpty()
                && !parts[1].equals(probe.vanillaKey)
                && (expectedVanillaTranslation == null || expectedVanillaTranslation.equals(parts[1]));

            boolean modTranslatedInWith = validVanillaFallback && !parts[0].equals(entry.key());
            boolean modTranslatedTopLevel = inner == null && !raw.isEmpty() && !raw.equals(entry.key());
            boolean spoofedFallback = (inner == null && raw.equals(entry.key()))
                || (inner != null && !validVanillaFallback);

            if (plugin.getConfigManager().isDebug()) {
                plugin.getLogger().info("[SignProbe:MOD] " + player.getName()
                    + " label=" + entry.label() + " key=" + entry.key()
                    + " raw=\"" + raw + "\" vanillaOk=" + (validVanillaFallback && !modTranslatedInWith)
                    + " modHit=" + (modTranslatedTopLevel || modTranslatedInWith)
                    + " spoof=" + spoofedFallback);
            }

            if (probe.manual && probe.requester != null) {
                String verdict = spoofedFallback ? "&cSPOOFED_FALLBACK"
                    : (modTranslatedTopLevel || modTranslatedInWith) ? "&eMOD_DETECTED" : "&aCLEAN";
                probe.requester.sendMessage(TextUtil.toComponent(
                    "&b[SignProbe] &f" + player.getName() + " &7key=&f" + entry.key()
                        + " &7raw=&f" + raw + " &7verdict=" + verdict
                ));
            }

            if (spoofedFallback) {
                plugin.flagPlayer(player, ViolationType.TRANSLATE_TIMEOUT_ALL,
                    "Translation fallback manipulation detected for " + entry.key() + " (raw=\"" + raw + "\")");
            } else if (modTranslatedTopLevel || modTranslatedInWith) {
                translated.add(entry.key());
                recordDetectedMod(player, profile, entry);
            } else {
                missing.add(entry.key());
            }
        }

        profile.setLastProbeKeys(translated, missing);
        profile.setProbeStatus(ProbeStatus.CLEAN);
    }

    private void recordDetectedMod(Player player, PlayerProfile profile, ProbeEntry entry) {
        if (entry.rule() == null) {
            return;
        }
        profile.addDetectedMod(entry.label());
        profile.addAlertedKey(entry.key());
        if (!entry.rule().isLogOnly()) {
            profile.addAlertedMod(entry.label());
            plugin.flagPlayer(player, ViolationType.CLIENT_MOD_BLOCKED,
                "Detected mod via translation key: " + entry.label() + " (" + entry.key() + ")");
        } else {
            plugin.getPlayerLogManager().log(player, LogType.PROBE,
                "Detected mod (log-only): " + entry.label() + " (" + entry.key() + ")");
        }
    }

    private void handleAnvilResponse(PacketReceiveEvent event) {
        UUID uuid = event.getUser().getUUID();
        if (uuid == null) {
            return;
        }
        ActiveAnvilProbe probe = activeAnvilProbes.remove(uuid);
        if (probe == null) {
            return;
        }
        event.setCancelled(true);
        SchedulerUtil.cancelQuietly(probe.closeTask);
        SchedulerUtil.cancelQuietly(probe.timeoutTask);
        event.getUser().sendPacket(new WrapperPlayServerCloseWindow(probe.windowId));

        WrapperPlayClientNameItem wrapper = new WrapperPlayClientNameItem(event);
        String raw = wrapper.getItemName() == null ? "" : wrapper.getItemName();

        // Expected format from lIlIllIIlIIIlIl.B/U: "<translated>\t<nonce>"
        int sepIdx = raw.lastIndexOf(ANVIL_SEP);
        boolean nonceOk = sepIdx != -1 && probe.nonce.equals(raw.substring(sepIdx + 1));
        String body = sepIdx != -1 ? raw.substring(0, sepIdx) : raw;
        boolean resolved = nonceOk && !body.isEmpty() && !body.equals(probe.entry.key());

        Player player = plugin.getServer().getPlayer(uuid);
        if (player == null) {
            return;
        }
        if (plugin.getConfigManager().isDebug()) {
            plugin.getLogger().info("[AnvilProbe] " + player.getName() + " key=" + probe.entry.key()
                + " nonce=" + probe.nonce + " raw=\"" + raw.replace("\t", "\\t")
                + "\" nonceOk=" + nonceOk + " resolved=" + resolved);
        }
        SchedulerUtil.runEntity(plugin, player, () -> {
            if ("__baseline__".equals(probe.entry.label()) && !resolved) {
                plugin.flagPlayer(player, ViolationType.ANVIL_TIMEOUT_ALL,
                    "Anvil translation baseline failed/spoofed (" + probe.entry.key() + ", raw=\"" + raw + "\")");
            } else if (probe.manual && probe.requester != null) {
                probe.requester.sendMessage(TextUtil.toComponent(
                    "&b[AnvilProbe] &f" + player.getName() + " &7key=&f" + probe.entry.key()
                        + " &7body=&f" + body + " &7nonceOk=" + nonceOk + " &7resolved=" + (resolved ? "&aYES" : "&cNO")
                ));
            }
        });
    }

    private static String extractBetweenMarkers(String line) {
        if (line == null) return null;
        int s = line.indexOf(MARKER_START);
        int e = line.lastIndexOf(MARKER_END);
        if (s != -1 && e > s) {
            return line.substring(s + MARKER_START.length(), e);
        }
        return null;
    }

    private static String escapeJson(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    public boolean isProbing(UUID uuid) {
        return activeSignProbes.containsKey(uuid) || activeAnvilProbes.containsKey(uuid);
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        stopProbes(event.getPlayer().getUniqueId());
    }

    public void shutdown() {
        for (UUID u : new ArrayList<>(activeSignProbes.keySet())) {
            stopProbes(u);
        }
        for (UUID u : new ArrayList<>(activeAnvilProbes.keySet())) {
            stopProbes(u);
        }
    }
}
