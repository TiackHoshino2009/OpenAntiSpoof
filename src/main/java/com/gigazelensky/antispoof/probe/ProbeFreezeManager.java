package com.gigazelensky.antispoof.probe;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.util.SchedulerUtil;
import com.gigazelensky.antispoof.util.TextUtil;
import io.papermc.paper.threadedregions.scheduler.ScheduledTask;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import org.bukkit.Location;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerDropItemEvent;
import org.bukkit.event.player.PlayerInteractEvent;
import org.bukkit.event.player.PlayerMoveEvent;
import org.bukkit.event.player.PlayerQuitEvent;

/**
 * Freezes players (movement, actions, and non-whitelisted commands) while AntiSpoof probes
 * are running, with an automatic safety timeout (reconstructed from probe-freeze subsystem).
 */
public final class ProbeFreezeManager implements Listener {
    private final AntiSpoofPlugin plugin;
    private final Map<UUID, ScheduledTask> frozenPlayers = new ConcurrentHashMap<>();
    private volatile List<Pattern> allowedCommandPatterns = List.of();

    public ProbeFreezeManager(AntiSpoofPlugin plugin) {
        this.plugin = plugin;
        reloadPatterns();
    }

    public void reloadPatterns() {
        List<Pattern> compiled = new ArrayList<>();
        for (String raw : plugin.getConfigManager().getProbeFreezeAllowedCommands()) {
            if (raw == null || raw.isBlank()) continue;
            try {
                compiled.add(Pattern.compile(raw, Pattern.CASE_INSENSITIVE));
            } catch (Exception ignored) {
            }
        }
        this.allowedCommandPatterns = List.copyOf(compiled);
    }

    public boolean isEnabled() {
        return plugin.getConfigManager().isProbeFreezeEnabled();
    }

    public boolean isFrozen(UUID uuid) {
        return uuid != null && frozenPlayers.containsKey(uuid);
    }

    public void freeze(Player player) {
        if (player == null || !player.isOnline() || !isEnabled()) {
            return;
        }
        UUID uuid = player.getUniqueId();
        if (plugin.isBypassed(uuid) || player.hasPermission("antispoof.bypass")) {
            return;
        }

        ScheduledTask prev = frozenPlayers.remove(uuid);
        SchedulerUtil.cancelQuietly(prev);

        long timeoutTicks = Math.max(40L, plugin.getConfigManager().getProbeFreezeTimeoutSeconds() * 20L);
        ScheduledTask safetyTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
            if (frozenPlayers.remove(uuid) != null && plugin.getConfigManager().isDebug()) {
                plugin.getLogger().info("[ProbeFreeze] Auto-unfroze " + player.getName() + " after safety timeout.");
            }
        }, timeoutTicks);

        frozenPlayers.put(uuid, safetyTask);
        if (plugin.getConfigManager().isDebug()) {
            plugin.getLogger().info("[ProbeFreeze] Froze " + player.getName() + " during verification probes.");
        }
    }

    public void unfreeze(UUID uuid) {
        if (uuid == null) return;
        ScheduledTask task = frozenPlayers.remove(uuid);
        SchedulerUtil.cancelQuietly(task);
    }

    public void tryUnfreezeIfClear(Player player) {
        if (player == null) return;
        UUID uuid = player.getUniqueId();
        if (!isFrozen(uuid)) return;
        boolean assetBusy = plugin.getAssetProbeListener() != null && plugin.getAssetProbeListener().isRunning(uuid);
        boolean keySpoofBusy = plugin.getKeySpoofRpProbeManager() != null && plugin.getKeySpoofRpProbeManager().isRunning(uuid);
        boolean rpSpoofBusy = plugin.getResourcePackSpoofDetector() != null && plugin.getResourcePackSpoofDetector().isRunning(uuid);
        if (!assetBusy && !keySpoofBusy && !rpSpoofBusy) {
            unfreeze(uuid);
            if (plugin.getConfigManager().isDebug()) {
                plugin.getLogger().info("[ProbeFreeze] Unfroze " + player.getName() + " (probes complete).");
            }
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onMove(PlayerMoveEvent event) {
        if (!isFrozen(event.getPlayer().getUniqueId())) return;
        Location from = event.getFrom();
        Location to = event.getTo();
        if (to == null) return;
        if (from.getX() != to.getX() || from.getY() != to.getY() || from.getZ() != to.getZ()) {
            Location locked = from.clone();
            locked.setYaw(to.getYaw());
            locked.setPitch(to.getPitch());
            event.setTo(locked);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onInteract(PlayerInteractEvent event) {
        if (isFrozen(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onBlockBreak(BlockBreakEvent event) {
        if (isFrozen(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onBlockPlace(BlockPlaceEvent event) {
        if (isFrozen(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onDrop(PlayerDropItemEvent event) {
        if (isFrozen(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onDamage(EntityDamageByEntityEvent event) {
        if (event.getDamager() instanceof Player p && isFrozen(p.getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOW)
    public void onCommand(PlayerCommandPreprocessEvent event) {
        Player player = event.getPlayer();
        if (!isFrozen(player.getUniqueId())) return;
        String msg = event.getMessage() == null ? "" : event.getMessage().trim();
        // Always permit AntiSpoof command-book verification tokens
        if (msg.regionMatches(true, 0, "/asverify_", 0, 10)) {
            return;
        }
        for (Pattern pat : allowedCommandPatterns) {
            if (pat.matcher(msg).matches()) {
                return;
            }
        }
        event.setCancelled(true);
        player.sendMessage(TextUtil.toComponent(plugin.getConfigManager().expandPrefixes(
            "%prefix% &ePlease wait while client verification completes..."
        )));
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        unfreeze(event.getPlayer().getUniqueId());
    }

    public void shutdown() {
        for (ScheduledTask t : frozenPlayers.values()) {
            SchedulerUtil.cancelQuietly(t);
        }
        frozenPlayers.clear();
    }
}
