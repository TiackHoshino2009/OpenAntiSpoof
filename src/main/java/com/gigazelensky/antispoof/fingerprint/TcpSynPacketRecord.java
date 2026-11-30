package com.gigazelensky.antispoof.fingerprint;

import java.time.Instant;
import org.pcap4j.packet.IpV4Packet.IpV4Header;
import org.pcap4j.packet.TcpPacket.TcpHeader;

public record TcpSynPacketRecord(Instant timestamp, IpV4Header ipv4Header, TcpHeader tcpHeader) {
}
