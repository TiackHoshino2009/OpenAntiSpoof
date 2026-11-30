package com.gigazelensky.antispoof.fingerprint;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.Optional;
import org.pcap4j.packet.IpV4Packet.IpV4Header;
import org.pcap4j.packet.TcpPacket.TcpHeader;

/**
 * Caffeine-backed cache mapping client IPv4 endpoints to observed TCP SYN signatures and handshake RTTs.
 */
public final class TcpSynCache {
    private final Cache<Ipv4Endpoint, TcpSignature> signatureByEndpoint;
    private final Cache<Inet4Address, TcpSignature> signatureByIp;
    private final Cache<Ipv4Endpoint, Long> synTimestampByEndpoint;
    private final Cache<Ipv4Endpoint, Long> handshakeRttByEndpoint;
    private final Cache<Inet4Address, Long> handshakeRttByIp;

    public TcpSynCache(Duration ttl) {
        Duration effective = ttl == null ? Duration.ofMinutes(5) : ttl;
        this.signatureByEndpoint = Caffeine.newBuilder().expireAfterWrite(effective).maximumSize(10_000).build();
        this.signatureByIp = Caffeine.newBuilder().expireAfterWrite(effective).maximumSize(10_000).build();
        this.synTimestampByEndpoint = Caffeine.newBuilder().expireAfterWrite(Duration.ofSeconds(30)).maximumSize(10_000).build();
        this.handshakeRttByEndpoint = Caffeine.newBuilder().expireAfterWrite(effective).maximumSize(10_000).build();
        this.handshakeRttByIp = Caffeine.newBuilder().expireAfterWrite(effective).maximumSize(10_000).build();
    }

    public void recordSyn(TcpSynPacketRecord packet) {
        if (packet == null || packet.ipv4Header() == null || packet.tcpHeader() == null) {
            return;
        }
        IpV4Header ip = packet.ipv4Header();
        TcpHeader tcp = packet.tcpHeader();
        Inet4Address srcIp = ip.getSrcAddr();
        int srcPort = tcp.getSrcPort().valueAsInt();
        Ipv4Endpoint endpoint = new Ipv4Endpoint(srcIp, srcPort);
        TcpSignature sig = TcpSignature.fromHeaders(ip, tcp);
        signatureByEndpoint.put(endpoint, sig);
        signatureByIp.put(srcIp, sig);
        synTimestampByEndpoint.put(endpoint, packet.timestamp().toEpochMilli());
    }

    public void recordAck(Inet4Address srcIp, int srcPort, long ackMillis) {
        if (srcIp == null) {
            return;
        }
        Ipv4Endpoint endpoint = new Ipv4Endpoint(srcIp, srcPort);
        Long synMillis = synTimestampByEndpoint.getIfPresent(endpoint);
        if (synMillis != null) {
            synTimestampByEndpoint.invalidate(endpoint);
            long rtt = ackMillis - synMillis;
            if (rtt >= 0L && rtt <= 15_000L) {
                handshakeRttByEndpoint.put(endpoint, rtt);
                handshakeRttByIp.put(srcIp, rtt);
            }
        }
    }

    public Optional<TcpSignature> findSignature(InetSocketAddress remote) {
        if (remote == null || !(remote.getAddress() instanceof Inet4Address ipv4)) {
            return Optional.empty();
        }
        TcpSignature exact = signatureByEndpoint.getIfPresent(new Ipv4Endpoint(ipv4, remote.getPort()));
        if (exact != null) {
            return Optional.of(exact);
        }
        return Optional.ofNullable(signatureByIp.getIfPresent(ipv4));
    }

    public Optional<Long> findHandshakeRttMs(InetSocketAddress remote) {
        if (remote == null || !(remote.getAddress() instanceof Inet4Address ipv4)) {
            return Optional.empty();
        }
        Long exact = handshakeRttByEndpoint.getIfPresent(new Ipv4Endpoint(ipv4, remote.getPort()));
        if (exact != null) {
            return Optional.of(exact);
        }
        return Optional.ofNullable(handshakeRttByIp.getIfPresent(ipv4));
    }

    public Optional<Long> findHandshakeRttMs(InetAddress addr) {
        if (!(addr instanceof Inet4Address ipv4)) {
            return Optional.empty();
        }
        return Optional.ofNullable(handshakeRttByIp.getIfPresent(ipv4));
    }

    public void clear() {
        signatureByEndpoint.invalidateAll();
        signatureByIp.invalidateAll();
        synTimestampByEndpoint.invalidateAll();
        handshakeRttByEndpoint.invalidateAll();
        handshakeRttByIp.invalidateAll();
    }
}
