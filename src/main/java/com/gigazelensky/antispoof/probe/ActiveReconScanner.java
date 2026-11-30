package com.gigazelensky.antispoof.probe;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.data.LogType;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import org.bukkit.entity.Player;

/**
 * Asynchronous TCP port reachability probe for proxy/VPN exit detection (reconstructed from lllllIIIlIllIII).
 */
public final class ActiveReconScanner {
    private final AntiSpoofPlugin plugin;
    private final ExecutorService executor = Executors.newFixedThreadPool(4, r -> {
        Thread t = new Thread(r, "AntiSpoof-ActiveRecon");
        t.setDaemon(true);
        return t;
    });

    public ActiveReconScanner(AntiSpoofPlugin plugin) {
        this.plugin = plugin;
    }

    public void scanOnTrigger(Player player, String trigger) {
        if (player == null || !plugin.getConfigManager().isActiveReconEnabled()) {
            return;
        }
        List<Integer> ports = plugin.getConfigManager().getActiveReconPorts();
        if (ports.isEmpty()) {
            return;
        }
        InetSocketAddress remote = player.getAddress();
        if (remote == null || remote.getAddress() == null) {
            if (plugin.getConfigManager().isDebug()) {
                plugin.getLogger().info("[ActiveRecon] Skipping scan for " + player.getName() + " (raw address unavailable).");
            }
            return;
        }
        InetAddress addr = remote.getAddress();
        if (addr.isLoopbackAddress() || addr.isSiteLocalAddress() || addr.isAnyLocalAddress()) {
            return;
        }
        int timeoutMs = plugin.getConfigManager().getActiveReconTimeoutMs();
        try {
            executor.submit(() -> {
                List<Integer> openPorts = new ArrayList<>();
                for (int port : ports) {
                    if (port <= 0 || port > 65535) continue;
                    try (Socket s = new Socket()) {
                        s.connect(new InetSocketAddress(addr, port), timeoutMs);
                        openPorts.add(port);
                    } catch (Throwable ignored) {
                    }
                }
                if (!openPorts.isEmpty()) {
                    plugin.getPlayerLogManager().log(
                        player,
                        LogType.PROBE,
                        "[ActiveRecon:" + trigger + "] Open ports on " + addr.getHostAddress() + ": " + openPorts
                    );
                }
            });
        } catch (RejectedExecutionException e) {
            plugin.getLogger().warning("[ActiveRecon] Executor rejected scan for " + player.getName() + ": " + e.getMessage());
        }
    }

    public void shutdown() {
        executor.shutdownNow();
    }
}
