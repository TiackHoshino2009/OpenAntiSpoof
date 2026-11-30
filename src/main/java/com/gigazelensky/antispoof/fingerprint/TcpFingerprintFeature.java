package com.gigazelensky.antispoof.fingerprint;

import java.util.Map;
import java.util.Optional;
import java.util.StringJoiner;
import org.pcap4j.packet.IpV4Packet.IpV4Header;
import org.pcap4j.packet.TcpMaximumSegmentSizeOption;
import org.pcap4j.packet.TcpPacket.TcpHeader;
import org.pcap4j.packet.TcpPacket.TcpOption;
import org.pcap4j.packet.TcpTimestampsOption;
import org.pcap4j.packet.TcpWindowScaleOption;
import org.pcap4j.packet.namednumber.TcpOptionKind;

/**
 * Passive TCP/IPv4 SYN fingerprint features and exact matching weights.
 */
public enum TcpFingerprintFeature {
    IP_TOTAL_LEN(Integer.class, 5.0),
    IP_IDENTIFICATION(Integer.class, 3.0),
    IP_TIME_TO_LIVE(Integer.class, 2.0),
    TCP_OPTIONS(String.class, 5.0),
    TCP_OFFSET(Integer.class, 5.0),
    TCP_WINDOW_SCALING(Integer.class, 3.0),
    TCP_WINDOW_SIZE(Integer.class, 2.0),
    TCP_TIMESTAMP(Integer.class, 2.0),
    TCP_TIMESTAMP_ECHO_REPLY(Integer.class, 2.0),
    TCP_MAXIMUM_SEGMENT_SIZE(Integer.class, 1.0);

    private final Class<?> valueType;
    private final double weight;

    TcpFingerprintFeature(Class<?> valueType, double weight) {
        this.valueType = valueType;
        this.weight = weight;
    }

    public Class<?> getValueType() {
        return valueType;
    }

    public double getWeight() {
        return weight;
    }

    public Optional<Object> extract(IpV4Header ip, TcpHeader tcp) {
        if (ip == null || tcp == null) {
            return Optional.empty();
        }
        return switch (this) {
            case IP_TOTAL_LEN -> Optional.of(ip.getTotalLengthAsInt());
            case IP_IDENTIFICATION -> Optional.of(ip.getIdentificationAsInt());
            case IP_TIME_TO_LIVE -> Optional.of(ip.getTtlAsInt());
            case TCP_OFFSET -> Optional.of((int) tcp.getDataOffset());
            case TCP_WINDOW_SIZE -> Optional.of(tcp.getWindowAsInt());
            case TCP_OPTIONS -> {
                StringJoiner joiner = new StringJoiner("|");
                for (TcpOption opt : tcp.getOptions()) {
                    if (opt != null && opt.getKind() != null) {
                        joiner.add(opt.getKind().name());
                    }
                }
                yield Optional.of(joiner.toString());
            }
            case TCP_WINDOW_SCALING -> {
                for (TcpOption opt : tcp.getOptions()) {
                    if (opt instanceof TcpWindowScaleOption ws && opt.getKind().equals(TcpOptionKind.WINDOW_SCALE)) {
                        yield Optional.of(ws.getShiftCountAsInt());
                    }
                }
                yield Optional.empty();
            }
            case TCP_TIMESTAMP -> {
                for (TcpOption opt : tcp.getOptions()) {
                    if (opt instanceof TcpTimestampsOption ts && opt.getKind().equals(TcpOptionKind.TIMESTAMPS)) {
                        yield Optional.of(ts.getTsValue());
                    }
                }
                yield Optional.empty();
            }
            case TCP_TIMESTAMP_ECHO_REPLY -> {
                for (TcpOption opt : tcp.getOptions()) {
                    if (opt instanceof TcpTimestampsOption ts && opt.getKind().equals(TcpOptionKind.TIMESTAMPS)) {
                        yield Optional.of(ts.getTsEchoReply());
                    }
                }
                yield Optional.empty();
            }
            case TCP_MAXIMUM_SEGMENT_SIZE -> {
                for (TcpOption opt : tcp.getOptions()) {
                    if (opt instanceof TcpMaximumSegmentSizeOption mss && opt.getKind().equals(TcpOptionKind.MAXIMUM_SEGMENT_SIZE)) {
                        yield Optional.of(mss.getMaxSegSizeAsInt());
                    }
                }
                yield Optional.empty();
            }
        };
    }

    public Optional<Object> getFrom(Map<TcpFingerprintFeature, Object> map) {
        Object val = map.get(this);
        if (val == null || !valueType.isInstance(val)) {
            return Optional.empty();
        }
        return Optional.of(valueType.cast(val));
    }

    public double scoreSimilarity(Object observed, Object reference) {
        if (observed == null || reference == null) {
            return 0.0;
        }
        if (this == TCP_OPTIONS) {
            String a = String.valueOf(observed);
            String b = String.valueOf(reference);
            if (a.equals(b)) {
                return 1.0;
            }
            if (a.isEmpty() || b.isEmpty()) {
                return 0.0;
            }
            String[] pa = a.split("\\|");
            String[] pb = b.split("\\|");
            int matches = 0;
            int max = Math.max(pa.length, pb.length);
            for (int i = 0; i < Math.min(pa.length, pb.length); i++) {
                if (pa[i].equals(pb[i])) {
                    matches++;
                }
            }
            return (double) matches / max;
        }
        if (observed instanceof Integer oi && reference instanceof Integer ri) {
            return switch (this) {
                case IP_TIME_TO_LIVE -> {
                    int diff = Math.abs(oi - ri);
                    if (diff <= 16) yield 1.0;
                    if (diff <= 32) yield 0.5;
                    yield 0.0;
                }
                case IP_IDENTIFICATION -> {
                    boolean oz = oi == 0;
                    boolean rz = ri == 0;
                    yield (oz == rz) ? 1.0 : 0.0;
                }
                case TCP_TIMESTAMP -> (oi != 0 && ri != 0) ? 1.0 : (oi.equals(ri) ? 1.0 : 0.0);
                case TCP_MAXIMUM_SEGMENT_SIZE -> Math.abs(oi - ri) <= 60 ? 1.0 : 0.0;
                case TCP_WINDOW_SIZE -> Math.abs(oi - ri) <= 1024 ? 1.0 : 0.0;
                default -> oi.equals(ri) ? 1.0 : 0.0;
            };
        }
        return observed.equals(reference) ? 1.0 : 0.0;
    }
}
