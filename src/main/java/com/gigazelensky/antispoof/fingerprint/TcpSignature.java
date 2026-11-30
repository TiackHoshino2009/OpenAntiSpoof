package com.gigazelensky.antispoof.fingerprint;

import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;
import org.pcap4j.packet.IpV4Packet.IpV4Header;
import org.pcap4j.packet.TcpPacket.TcpHeader;

public record TcpSignature(Map<TcpFingerprintFeature, Object> features) {
    public TcpSignature {
        EnumMap<TcpFingerprintFeature, Object> copy = new EnumMap<>(TcpFingerprintFeature.class);
        if (features != null) {
            copy.putAll(features);
        }
        features = Collections.unmodifiableMap(copy);
    }

    public static TcpSignature fromHeaders(IpV4Header ip, TcpHeader tcp) {
        EnumMap<TcpFingerprintFeature, Object> map = new EnumMap<>(TcpFingerprintFeature.class);
        for (TcpFingerprintFeature feature : TcpFingerprintFeature.values()) {
            feature.extract(ip, tcp).ifPresent(val -> map.put(feature, val));
        }
        return new TcpSignature(map);
    }

    public double similarityTo(TcpSignature reference) {
        if (reference == null) {
            return 0.0;
        }
        double weightedScore = 0.0;
        double totalWeight = 0.0;
        for (TcpFingerprintFeature feature : TcpFingerprintFeature.values()) {
            Object obs = features.get(feature);
            Object ref = reference.features.get(feature);
            if (ref == null && obs == null) {
                continue;
            }
            totalWeight += feature.getWeight();
            if (obs != null && ref != null) {
                weightedScore += feature.getWeight() * feature.scoreSimilarity(obs, ref);
            }
        }
        return totalWeight == 0.0 ? 0.0 : weightedScore / totalWeight;
    }
}
