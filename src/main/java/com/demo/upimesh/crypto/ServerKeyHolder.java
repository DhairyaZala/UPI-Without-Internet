package com.demo.upimesh.crypto;

import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

/**
 * Holds the server's RSA keypairs, identified by a keyId.
 *
 * Why several keys and a keyId?
 *   Packets can sit inside the mesh for hours. If the server restarts or rotates
 *   its key in that time, a packet encrypted to the OLD public key must still be
 *   decryptable. So every packet carries the keyId it was encrypted to, and the
 *   server keeps old private keys around (until you decide to retire them).
 *
 * Persistence:
 *   Keys are stored in {@code upi.mesh.key-store-dir} so a restart does not
 *   invalidate in-flight packets. This is a DEMO storage format (plain base64
 *   files, owner-only permissions where the OS supports it). In production the
 *   private keys belong in an HSM / KMS and never on the app's disk.
 */
@Component
public class ServerKeyHolder {

    private static final Logger log = LoggerFactory.getLogger(ServerKeyHolder.class);
    private static final String CURRENT_FILE = "current";

    @Value("${upi.mesh.key-store-dir:./data/keys}")
    private String keyStoreDir;

    private final Map<String, KeyPair> keys = new ConcurrentHashMap<>();
    private volatile String currentKeyId;

    @PostConstruct
    public void init() throws Exception {
        Path dir = Path.of(keyStoreDir);
        Files.createDirectories(dir);
        loadFromDisk(dir);

        if (keys.isEmpty()) {
            rotate();
        } else {
            Path cur = dir.resolve(CURRENT_FILE);
            String saved = Files.exists(cur) ? Files.readString(cur).trim() : null;
            currentKeyId = (saved != null && keys.containsKey(saved)) ? saved : keys.keySet().iterator().next();
            log.info("Loaded {} server key(s) from {}; current keyId={}", keys.size(), dir, currentKeyId);
        }
    }

    /**
     * Generate a new keypair and make it the current one. Old keys stay valid for decryption.
     */
    public synchronized String rotate() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair kp = gen.generateKeyPair();
        String id = keyIdOf(kp.getPublic());
        keys.put(id, kp);
        currentKeyId = id;
        persist(id, kp);
        log.info("Server RSA keypair generated (2048-bit). keyId={}", id);
        return id;
    }

    /** keyId = first 16 hex chars of SHA-256 over the DER-encoded public key. */
    public static String keyIdOf(PublicKey pub) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(pub.getEncoded());
        return HexFormat.of().formatHex(digest).substring(0, 16);
    }

    public String getCurrentKeyId() {
        return currentKeyId;
    }

    public PublicKey getPublicKey() {
        return keys.get(currentKeyId).getPublic();
    }

    public PublicKey getPublicKey(String keyId) {
        KeyPair kp = keys.get(keyId);
        return kp == null ? null : kp.getPublic();
    }

    /** @return the private key for this keyId, or null if the server does not know that key. */
    public PrivateKey getPrivateKey(String keyId) {
        KeyPair kp = keys.get(keyId);
        return kp == null ? null : kp.getPrivate();
    }

    public String getPublicKeyBase64() {
        return Base64.getEncoder().encodeToString(getPublicKey().getEncoded());
    }

    // ------------------------------------------------------------ persistence

    private void persist(String id, KeyPair kp) throws IOException {
        Path dir = Path.of(keyStoreDir);
        Files.createDirectories(dir);
        Path priv = dir.resolve(id + ".key");
        Path pub = dir.resolve(id + ".pub");
        Files.writeString(priv, Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded()), StandardCharsets.UTF_8);
        Files.writeString(pub, Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()), StandardCharsets.UTF_8);
        try {
            Files.setPosixFilePermissions(priv, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystem (e.g. Windows) - nothing we can do here in a demo.
        }
        Files.writeString(dir.resolve(CURRENT_FILE), id, StandardCharsets.UTF_8);
    }

    private void loadFromDisk(Path dir) throws Exception {
        KeyFactory kf = KeyFactory.getInstance("RSA");
        try (Stream<Path> files = Files.list(dir)) {
            for (Path p : (Iterable<Path>) files.filter(f -> f.getFileName().toString().endsWith(".key"))::iterator) {
                String id = p.getFileName().toString().replaceFirst("\\.key$", "");
                Path pubPath = dir.resolve(id + ".pub");
                if (!Files.exists(pubPath)) continue;
                byte[] privBytes = Base64.getDecoder().decode(Files.readString(p).trim());
                byte[] pubBytes = Base64.getDecoder().decode(Files.readString(pubPath).trim());
                PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(privBytes));
                PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(pubBytes));
                keys.put(id, new KeyPair(pub, priv));
            }
        }
    }
}
