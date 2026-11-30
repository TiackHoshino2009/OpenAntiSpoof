package com.gigazelensky.antispoof.fingerprint;

import com.gigazelensky.antispoof.data.OsInfo;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.EnumMap;
import java.util.Map;
import java.util.Optional;
import java.util.logging.Logger;

/**
 * Coordinates passive Pcap4J TCP SYN sniffing and weighted OS signature classification.
 */
public final class OsFingerprintManager {
    private final TcpSynCache cache;
    private final PcapSnifferThread snifferThread;

    public OsFingerprintManager(Logger logger, String interfaceName, int[] ports, Duration cacheTtl) {
        this.cache = new TcpSynCache(cacheTtl);
        this.snifferThread = new PcapSnifferThread(logger, interfaceName, ports, cache);
    }

    public void start() {
        if (!snifferThread.isAlive()) {
            snifferThread.start();
        }
    }

    public void stop() {
        snifferThread.shutdown();
        cache.clear();
    }

    public boolean isSnifferActive() {
        return snifferThread.isActive();
    }

    public TcpSynCache getCache() {
        return cache;
    }

    public Optional<OsInfo> classify(InetSocketAddress remote) {
        Optional<TcpSignature> optSig = cache.findSignature(remote);
        if (optSig.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(classifySignature(optSig.get()));
    }

    public OsInfo classifySignature(TcpSignature observed) {
        OperatingSystem bestOs = null;
        double bestScore = -1.0;
        Map<OperatingSystem, Double> scores = new EnumMap<>(OperatingSystem.class);
        for (OperatingSystem os : OperatingSystem.values()) {
            double score = observed.similarityTo(os.getReferenceSignature());
            scores.put(os, score);
            if (score > bestScore) {
                bestScore = score;
                bestOs = os;
            }
        }
        if (bestOs == null || bestScore < 0.35) {
            return new OsInfo("Unknown", Math.max(0.0, bestScore), "tcp-syn");
        }
        return new OsInfo(bestOs.getDisplayName(), bestScore, "tcp-syn");
    }
}
