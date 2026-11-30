package com.gigazelensky.antispoof.probe;

import com.github.retrooper.packetevents.PacketEvents;
import com.github.retrooper.packetevents.protocol.chat.Node;
import com.github.retrooper.packetevents.wrapper.play.server.WrapperPlayServerDeclareCommands;
import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.core.ViolationType;
import com.gigazelensky.antispoof.data.LogType;
import com.gigazelensky.antispoof.util.SchedulerUtil;
import com.gigazelensky.antispoof.util.TextUtil;
import io.papermc.paper.threadedregions.scheduler.ScheduledTask;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import net.kyori.adventure.inventory.Book;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.event.ClickEvent;
import org.bukkit.NamespacedKey;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerQuitEvent;

/**
 * Exact AntiSpoof 1.5.0 Command-Book Probe (ported from IIlIIIlIlIIlIII.w + IIlIIIlIlIIlIII.r):
 * Sends DeclareCommands with a random literal command `/asverify_<nonce>` and opens a
 * Written Book containing ClickEvent(RUN_COMMAND, "/asverify_<nonce>") to test for OpSec /
 * ExploitFixer-style client-side command-book blockers.
 */
public final class CommandBookProbeManager implements Listener {
    private record ActiveBook(String commandToken, CommandSender requester, ScheduledTask timeoutTask) {
    }

    private final AntiSpoofPlugin plugin;
    private final NamespacedKey probeTagKey;
    private final Map<UUID, ActiveBook> activeBooks = new ConcurrentHashMap<>();
    private volatile ScheduledTask cleanupTask;

    public CommandBookProbeManager(AntiSpoofPlugin plugin) {
        this.plugin = plugin;
        this.probeTagKey = new NamespacedKey(plugin, "probe_book");
    }

    public void start() {
        cleanupTask = SchedulerUtil.runGlobalTimer(plugin, () -> {
            activeBooks.keySet().removeIf(uuid -> plugin.getServer().getPlayer(uuid) == null);
        }, 200L, 200L);
    }

    public void runBookProbe(Player player, CommandSender requester) {
        if (player == null || !player.isOnline()) {
            return;
        }
        if (plugin.isBedrock(player)) {
            if (requester != null) {
                requester.sendMessage(TextUtil.toComponent("&eSkipped Bedrock player: &f" + player.getName()));
            }
            return;
        }
        UUID id = player.getUniqueId();
        ActiveBook prev = activeBooks.remove(id);
        if (prev != null) {
            SchedulerUtil.cancelQuietly(prev.timeoutTask());
        }

        String token = "asverify_" + TranslationProbeManager.generateNonce();
        SchedulerUtil.runEntity(plugin, player, () -> {
            if (!player.isOnline()) {
                return;
            }
            try {
                // Exact IIlIIIlIlIIlIII.r: declare synthetic command node to client
                Node root = new Node((byte) 0, List.of(1), 0, null, (Integer) null, null, null);
                Node cmdNode = new Node((byte) 5, Collections.emptyList(), 0, token, (Integer) null, null, null);
                PacketEvents.getAPI().getPlayerManager().sendPacket(
                    player,
                    new WrapperPlayServerDeclareCommands(List.of(root, cmdNode), 0)
                );

                // Exact IIlIIIlIlIIlIII.w: open verification book with RUN_COMMAND click event
                Component page = TextUtil.toComponent(
                    "&0&lServer Verification\n\n&8Click the line below to continue.\n\n"
                        + "&1&l&nVerify my session\n\n&8When Minecraft asks, press &0Run Command&8."
                ).clickEvent(ClickEvent.runCommand("/" + token));

                Book probeBook = Book.book(
                    Component.text("Server Verification"),
                    Component.text("Server"),
                    page
                );
                player.openBook(probeBook);

                ScheduledTask timeout = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                    ActiveBook expired = activeBooks.remove(id);
                    if (expired != null && player.isOnline()) {
                        player.updateCommands();
                        String msg = "[CommandBookProbe] " + player.getName() + " timed out (no click / blocked by OpSec?)";
                        plugin.getLogger().warning(msg);
                        plugin.flagPlayer(player, ViolationType.COMMAND_BOOK_BLOCKED, "Command-book verification not completed");
                        if (requester != null) {
                            requester.sendMessage(TextUtil.toComponent("&c[CommandBookProbe] &e" + player.getName() + " &ctimed out / blocked!"));
                        }
                    }
                }, 240L); // 12 seconds

                activeBooks.put(id, new ActiveBook(token, requester, timeout));
                plugin.getLogger().info("[CommandBookProbe] Sent book probe /" + token + " to " + player.getName());
                plugin.getPlayerLogManager().log(player, LogType.PROBE, "Sent command-book verification probe (/" + token + ").");
            } catch (Throwable t) {
                plugin.flagPlayer(player, ViolationType.COMMAND_BOOK_BLOCKED, "Command-book probe rejected: " + t.getMessage());
            }
        });
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onCommand(PlayerCommandPreprocessEvent event) {
        Player player = event.getPlayer();
        ActiveBook active = activeBooks.get(player.getUniqueId());
        if (active == null) return;

        String raw = event.getMessage() == null ? "" : event.getMessage().trim();
        if (raw.equalsIgnoreCase("/" + active.commandToken())) {
            event.setCancelled(true);
            activeBooks.remove(player.getUniqueId());
            SchedulerUtil.cancelQuietly(active.timeoutTask());
            player.updateCommands();
            plugin.getLogger().info("[CommandBookProbe] " + player.getName() + " PASSED (clicked /" + active.commandToken() + ")");
            if (active.requester() != null) {
                active.requester().sendMessage(TextUtil.toComponent("&a[CommandBookProbe] &f" + player.getName() + " &aPASSED!"));
            } else {
                player.sendMessage(TextUtil.toComponent("&a[CommandBookProbe] &fVerification PASSED!"));
            }
        }
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        ActiveBook prev = activeBooks.remove(event.getPlayer().getUniqueId());
        if (prev != null) {
            SchedulerUtil.cancelQuietly(prev.timeoutTask());
        }
    }

    public NamespacedKey getProbeTagKey() {
        return probeTagKey;
    }

    public void shutdown() {
        SchedulerUtil.cancelQuietly(cleanupTask);
        for (ActiveBook b : activeBooks.values()) {
            SchedulerUtil.cancelQuietly(b.timeoutTask());
        }
        activeBooks.clear();
    }
}
