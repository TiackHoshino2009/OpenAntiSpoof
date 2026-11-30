package com.gigazelensky.antispoof.fingerprint;

import java.net.Inet4Address;
import java.time.Instant;
import java.util.Arrays;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArraySet;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.pcap4j.core.BpfProgram;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;

/**
 * Passive Pcap4J TCP SYN/ACK sniffer thread used for OS fingerprinting and proxy handshake RTT measurement.
 * Gracefully degrades if libpcap/Npcap is unavailable or lacks capture permissions.
 */
public final class PcapSnifferThread extends Thread {
    private final Logger logger;
    private final String interfaceName;
    private final int[] targetPorts;
    private final TcpSynCache cache;
    private final Set<Consumer<TcpSynPacketRecord>> listeners = new CopyOnWriteArraySet<>();
    private volatile PcapHandle handle;
    private volatile boolean active;

    public PcapSnifferThread(Logger logger, String interfaceName, int[] targetPorts, TcpSynCache cache) {
        super("AntiSpoof-PcapSniffer");
        setDaemon(true);
        this.logger = logger;
        this.interfaceName = interfaceName;
        this.targetPorts = targetPorts == null ? new int[0] : Arrays.stream(targetPorts).filter(p -> p > 0).distinct().toArray();
        this.cache = cache;
    }

    public void addSynListener(Consumer<TcpSynPacketRecord> listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    public boolean isActive() {
        return active;
    }

    @Override
    public void run() {
        if (targetPorts.length == 0) {
            return;
        }
        try {
            PcapNetworkInterface nif = resolveInterface();
            if (nif == null) {
                logger.info("[TCP Sniffer] No suitable capture interface found; passive TCP fingerprinting disabled.");
                return;
            }
            handle = nif.openLive(65536, PcapNetworkInterface.PromiscuousMode.NONPROMISCUOUS, 50);
            String filter = buildBpfFilter(targetPorts);
            handle.setFilter(filter, BpfProgram.BpfCompileMode.OPTIMIZE);
            active = true;
            logger.info("[TCP Sniffer] Listening on " + nif.getName() + " with filter: " + filter);

            handle.loop(-1, (Packet packet) -> {
                if (!active || packet == null) {
                    return;
                }
                IpV4Packet ip = packet.get(IpV4Packet.class);
                TcpPacket tcp = packet.get(TcpPacket.class);
                if (ip == null || tcp == null) {
                    return;
                }
                TcpPacket.TcpHeader tcpHeader = tcp.getHeader();
                IpV4Packet.IpV4Header ipHeader = ip.getHeader();
                if (tcpHeader.getSyn() && !tcpHeader.getAck()) {
                    TcpSynPacketRecord rec = new TcpSynPacketRecord(Instant.now(), ipHeader, tcpHeader);
                    cache.recordSyn(rec);
                    for (Consumer<TcpSynPacketRecord> l : listeners) {
                        try {
                            l.accept(rec);
                        } catch (Throwable ignored) {
                        }
                    }
                } else if (tcpHeader.getAck() && !tcpHeader.getSyn()) {
                    Inet4Address src = ipHeader.getSrcAddr();
                    cache.recordAck(src, tcpHeader.getSrcPort().valueAsInt(), System.currentTimeMillis());
                }
            });
        } catch (UnsatisfiedLinkError | NoClassDefFoundError e) {
            logger.info("[TCP Sniffer] Native libpcap/Npcap unavailable (" + e.getMessage() + "); falling back to non-pcap checks.");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Throwable t) {
            if (active) {
                logger.log(Level.WARNING, "[TCP Sniffer] Stopped due to error: " + t.getMessage());
            }
        } finally {
            active = false;
            closeHandle();
        }
    }

    private PcapNetworkInterface resolveInterface() throws Exception {
        if (interfaceName != null && !interfaceName.isBlank() && !"auto".equalsIgnoreCase(interfaceName)) {
            PcapNetworkInterface explicit = Pcaps.getDevByName(interfaceName);
            if (explicit != null) {
                return explicit;
            }
        }
        for (PcapNetworkInterface nif : Pcaps.findAllDevs()) {
            if (!nif.isLoopBack() && nif.isUp() && !nif.getAddresses().isEmpty()) {
                return nif;
            }
        }
        return null;
    }

    private static String buildBpfFilter(int[] ports) {
        StringBuilder sb = new StringBuilder("ip and tcp and (");
        for (int i = 0; i < ports.length; i++) {
            if (i > 0) {
                sb.append(" or ");
            }
            sb.append("dst port ").append(ports[i]);
        }
        sb.append(") and (tcp[tcpflags] & (tcp-syn|tcp-ack) != 0)");
        return sb.toString();
    }

    public void shutdown() {
        active = false;
        closeHandle();
        interrupt();
    }

    private void closeHandle() {
        PcapHandle h = handle;
        handle = null;
        if (h != null && h.isOpen()) {
            try {
                h.breakLoop();
            } catch (Throwable ignored) {
            }
            try {
                h.close();
            } catch (Throwable ignored) {
            }
        }
    }
}
