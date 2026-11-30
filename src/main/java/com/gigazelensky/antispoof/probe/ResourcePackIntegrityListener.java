package com.gigazelensky.antispoof.probe;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.core.ViolationType;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.event.player.PlayerResourcePackStatusEvent;

/**
 * Monitors resource-pack ACCEPTED -> SUCCESSFULLY_LOADED timing anomalies (reconstructed from llllIlIIIlIIIlI).
 */
public final class ResourcePackIntegrityListener implements Listener {
    private static final long MIN_REALISTIC_LOAD_MS = 400L;

    private final AntiSpoofPlugin plugin;
    private final Map<UUID, Long> acceptedAt = new ConcurrentHashMap<>();

    public ResourcePackIntegrityListener(AntiSpoofPlugin plugin) {
        this.plugin = plugin;
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPackStatus(PlayerResourcePackStatusEvent event) {
        Player player = event.getPlayer();
        if (player == null || plugin.isBedrock(player)) {
            return;
        }
        UUID id = player.getUniqueId();
        PlayerResourcePackStatusEvent.Status st = event.getStatus();
        if (st == PlayerResourcePackStatusEvent.Status.ACCEPTED) {
            acceptedAt.put(id, System.currentTimeMillis());
        } else if (st == PlayerResourcePackStatusEvent.Status.SUCCESSFULLY_LOADED) {
            Long start = acceptedAt.remove(id);
            if (start != null && (System.currentTimeMillis() - start) < 5L) {
                plugin.flagPlayer(player, ViolationType.RESOURCE_PACK_INTEGRITY, "Instantaneous resource pack load response (<5ms)");
            }
        } else if (st == PlayerResourcePackStatusEvent.Status.DECLINED || st == PlayerResourcePackStatusEvent.Status.FAILED_DOWNLOAD) {
            acceptedAt.remove(id);
        }
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        acceptedAt.remove(event.getPlayer().getUniqueId());
    }

    public static long getMinRealisticLoadMs() {
        return MIN_REALISTIC_LOAD_MS;
    }
}
