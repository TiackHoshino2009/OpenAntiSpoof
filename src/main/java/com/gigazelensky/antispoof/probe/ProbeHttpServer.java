package com.gigazelensky.antispoof.probe;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import fi.iki.elonen.NanoHTTPD;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiConsumer;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Embedded NanoHTTPD server serving synthetic ZIP resource packs for identity cache-probing,
 * asset probing, and pack-integrity verification (reconstructed from IIIlIlIlIIIIIIl + lllIlIllIIIIllI).
 */
public final class ProbeHttpServer extends NanoHTTPD {
    public static final Response.IStatus STATUS_USE_PROXY = new Response.IStatus() {
        @Override
        public String getDescription() {
            return "305 Use Proxy";
        }

        @Override
        public int getRequestStatus() {
            return 305;
        }
    };

    private final AntiSpoofPlugin plugin;
    private final Map<String, byte[]> packBytesByToken = new ConcurrentHashMap<>();
    private final Map<String, UUID> tokenToPlayer = new ConcurrentHashMap<>();
    private final Set<String> fetchedTokens = ConcurrentHashMap.newKeySet();
    private final Set<String> rejectTokens = ConcurrentHashMap.newKeySet();
    private volatile BiConsumer<UUID, String> fetchCallback;

    public ProbeHttpServer(AntiSpoofPlugin plugin, String bindHost, int port) {
        super(bindHost == null || bindHost.isBlank() ? "0.0.0.0" : bindHost, port);
        this.plugin = plugin;
    }

    public void setFetchCallback(BiConsumer<UUID, String> callback) {
        this.fetchCallback = callback;
    }

    public String registerPack(UUID playerId, String token, byte[] zipBytes, boolean rejectOnFetch) {
        String cleanToken = token.startsWith("/") ? token.substring(1) : token;
        packBytesByToken.put(cleanToken, zipBytes);
        if (playerId != null) {
            tokenToPlayer.put(cleanToken, playerId);
        }
        if (rejectOnFetch) {
            rejectTokens.add(cleanToken);
        } else {
            rejectTokens.remove(cleanToken);
        }
        String host = plugin.getConfigManager().getHttpPublicHost();
        int port = getListeningPort() > 0 ? getListeningPort() : plugin.getConfigManager().getHttpPort();
        return "http://" + host + ":" + port + "/" + cleanToken;
    }

    public boolean wasFetched(String token) {
        String clean = token.startsWith("/") ? token.substring(1) : token;
        return fetchedTokens.contains(clean);
    }

    public void cleanupPlayer(UUID playerId) {
        if (playerId == null) {
            return;
        }
        tokenToPlayer.entrySet().removeIf(e -> {
            if (playerId.equals(e.getValue())) {
                packBytesByToken.remove(e.getKey());
                fetchedTokens.remove(e.getKey());
                rejectTokens.remove(e.getKey());
                return true;
            }
            return false;
        });
    }

    @Override
    public Response serve(IHTTPSession session) {
        String uri = session.getUri();
        if (uri == null || uri.length() <= 1) {
            return newFixedLengthResponse(Response.Status.NOT_FOUND, MIME_PLAINTEXT, "Not Found");
        }
        String token = uri.startsWith("/") ? uri.substring(1) : uri;
        int q = token.indexOf('?');
        if (q != -1) {
            token = token.substring(0, q);
        }
        byte[] payload = packBytesByToken.get(token);
        if (payload == null) {
            return newFixedLengthResponse(Response.Status.NOT_FOUND, MIME_PLAINTEXT, "Not Found");
        }
        fetchedTokens.add(token);
        UUID owner = tokenToPlayer.get(token);
        BiConsumer<UUID, String> cb = fetchCallback;
        if (cb != null && owner != null) {
            try {
                cb.accept(owner, token);
            } catch (Throwable ignored) {
            }
        }
        if (rejectTokens.contains(token)) {
            return newFixedLengthResponse(STATUS_USE_PROXY, MIME_PLAINTEXT, "");
        }
        Response resp = newFixedLengthResponse(Response.Status.OK, "application/zip", new ByteArrayInputStream(payload), payload.length);
        if (token.startsWith("rphoney-") || token.startsWith("rpverify-") || token.startsWith("ks-") || token.startsWith("kslab-")) {
            resp.addHeader("Cache-Control", "no-store, no-cache, must-revalidate");
        } else {
            resp.addHeader("Cache-Control", "public, max-age=31536000");
        }
        return resp;
    }

    public static byte[] buildMinimalPack(String markerId, String extraEntryPath, byte[] extraEntryBytes) {
        try (ByteArrayOutputStream baos = new ByteArrayOutputStream();
             ZipOutputStream zos = new ZipOutputStream(baos, StandardCharsets.UTF_8)) {
            zos.putNextEntry(new ZipEntry("pack.mcmeta"));
            String mcmeta = "{\"pack\":{\"pack_format\":15,\"description\":\"AntiSpoof Probe " + markerId + "\"}}";
            zos.write(mcmeta.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
            if (extraEntryPath != null && !extraEntryPath.isBlank()) {
                zos.putNextEntry(new ZipEntry(extraEntryPath));
                zos.write(extraEntryBytes != null ? extraEntryBytes : markerId.getBytes(StandardCharsets.UTF_8));
                zos.closeEntry();
            }
            zos.finish();
            return baos.toByteArray();
        } catch (IOException e) {
            return new byte[0];
        }
    }

    public static byte[] buildMultiFilePack(int packFormat, String description, Map<String, byte[]> files) {
        try (ByteArrayOutputStream baos = new ByteArrayOutputStream();
             ZipOutputStream zos = new ZipOutputStream(baos, StandardCharsets.UTF_8)) {
            zos.putNextEntry(new ZipEntry("pack.mcmeta"));
            String safeDesc = description == null ? "AntiSpoof Probe" : description.replace("\"", "");
            String mcmeta = "{\"pack\":{\"pack_format\":" + packFormat
                + ",\"supported_formats\":[15,64],\"description\":\"" + safeDesc + "\"}}";
            zos.write(mcmeta.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
            if (files != null) {
                for (Map.Entry<String, byte[]> entry : files.entrySet()) {
                    if (entry.getKey() == null || entry.getKey().isBlank() || entry.getValue() == null) {
                        continue;
                    }
                    zos.putNextEntry(new ZipEntry(entry.getKey()));
                    zos.write(entry.getValue());
                    zos.closeEntry();
                }
            }
            zos.finish();
            return baos.toByteArray();
        } catch (IOException e) {
            return new byte[0];
        }
    }

    public static byte[] sha1(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-1").digest(data);
        } catch (Exception e) {
            return new byte[20];
        }
    }

    public static String sha1Hex(byte[] data) {
        byte[] digest = sha1(data);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }
}
