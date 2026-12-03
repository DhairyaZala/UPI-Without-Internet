package com.demo.upimesh.crypto;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.demo.upimesh.model.PaymentInstruction;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Hybrid encryption - the same pattern used by TLS, PGP, Signal, etc.
 *
 * Wire format (after base64 encoding):
 *   [ 256 bytes RSA-OAEP encrypted AES key ][ 12 bytes GCM IV ][ ciphertext + 16-byte tag ]
 *
 * IMPORTANT - encryption is NOT authentication.
 *   Anyone can fetch the server's public key and produce a valid ciphertext. GCM
 *   only proves the ciphertext was not modified in transit; it does not prove WHO
 *   made it. Sender authenticity comes from the device signature inside the
 *   payload (see {@link DeviceSignatureService}).
 *
 * IMPORTANT - the idempotency key is computed over the DECODED bytes.
 *   Java's Base64 decoder accepts non-canonical encodings (e.g. "QQ==" and "QR=="
 *   decode to the same byte). Hashing the base64 text would let a relay create a
 *   second "different" copy of the same packet that decrypts fine but has a
 *   different hash. So we (a) reject any ciphertext that is not canonical base64
 *   and (b) hash the decoded bytes.
 */
@Service
public class HybridCryptoService {

    private static final String RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final String AES_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int AES_KEY_BITS = 256;
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int RSA_ENCRYPTED_KEY_BYTES = 256; // for 2048-bit RSA

    private final SecureRandom rng = new SecureRandom();
    private final ObjectMapper json = new ObjectMapper();

    @Autowired
    private ServerKeyHolder serverKey;

    /** Thrown when the packet names a keyId this server does not hold. */
    public static class UnknownKeyException extends Exception {
        public UnknownKeyException(String keyId) {
            super("Unknown server keyId: " + keyId);
        }
    }

    /**
     * Encrypt a payment instruction with the server's public key.
     * Called by the simulated sender device.
     */
    public String encrypt(PaymentInstruction instruction, PublicKey serverPublicKey) throws Exception {
        byte[] plaintext = json.writeValueAsBytes(instruction);

        // 1. Generate a one-time AES key for this packet.
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(AES_KEY_BITS);
        SecretKey aesKey = kg.generateKey();

        // 2. AES-GCM encrypt the payload.
        byte[] iv = new byte[GCM_IV_BYTES];
        rng.nextBytes(iv);
        Cipher aes = Cipher.getInstance(AES_TRANSFORMATION);
        aes.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] aesCiphertext = aes.doFinal(plaintext);

        // 3. RSA-OAEP encrypt the AES key with the server's public key.
        Cipher rsa = Cipher.getInstance(RSA_TRANSFORMATION);
        OAEPParameterSpec oaep = new OAEPParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
        rsa.init(Cipher.ENCRYPT_MODE, serverPublicKey, oaep);
        byte[] encryptedAesKey = rsa.doFinal(aesKey.getEncoded());

        // 4. Pack: [encrypted AES key][IV][AES ciphertext + tag]
        ByteBuffer buf = ByteBuffer.allocate(encryptedAesKey.length + iv.length + aesCiphertext.length);
        buf.put(encryptedAesKey);
        buf.put(iv);
        buf.put(aesCiphertext);

        return Base64.getEncoder().encodeToString(buf.array());
    }

    /**
     * Strict base64 decode: the input must be EXACTLY what a standard encoder would
     * produce for the decoded bytes. Anything else (stray trailing bits, whitespace,
     * missing padding, alternative alphabet) is rejected.
     *
     * @throws IllegalArgumentException if the input is not canonical base64
     */
    public byte[] decodeCanonical(String base64) {
        byte[] decoded = Base64.getDecoder().decode(base64); // throws IllegalArgumentException if malformed
        if (!Base64.getEncoder().encodeToString(decoded).equals(base64)) {
            throw new IllegalArgumentException("non_canonical_base64");
        }
        return decoded;
    }

    /** Hex SHA-256 of raw bytes. THIS (over decoded ciphertext bytes) is the idempotency key. */
    public String sha256Hex(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    /** Convenience: canonical-decode then hash. */
    public String hashCiphertext(String base64Ciphertext) throws Exception {
        return sha256Hex(decodeCanonical(base64Ciphertext));
    }

    /**
     * Decrypt with the server private key named by {@code keyId}.
     * If anything has been tampered with - wrong key, modified ciphertext,
     * truncated input - this throws.
     */
    public PaymentInstruction decrypt(byte[] all, String keyId) throws Exception {
        PrivateKey priv = serverKey.getPrivateKey(keyId);
        if (priv == null) {
            throw new UnknownKeyException(keyId);
        }

        if (all.length < RSA_ENCRYPTED_KEY_BYTES + GCM_IV_BYTES + GCM_TAG_BITS / 8) {
            throw new IllegalArgumentException("Ciphertext too short");
        }

        byte[] encryptedAesKey = new byte[RSA_ENCRYPTED_KEY_BYTES];
        byte[] iv = new byte[GCM_IV_BYTES];
        byte[] aesCiphertext = new byte[all.length - RSA_ENCRYPTED_KEY_BYTES - GCM_IV_BYTES];

        ByteBuffer buf = ByteBuffer.wrap(all);
        buf.get(encryptedAesKey);
        buf.get(iv);
        buf.get(aesCiphertext);

        // 1. RSA-decrypt the AES key.
        Cipher rsa = Cipher.getInstance(RSA_TRANSFORMATION);
        OAEPParameterSpec oaep = new OAEPParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
        rsa.init(Cipher.DECRYPT_MODE, priv, oaep);
        byte[] aesKeyBytes = rsa.doFinal(encryptedAesKey);
        SecretKey aesKey = new SecretKeySpec(aesKeyBytes, "AES");

        // 2. AES-GCM decrypt + verify the tag.
        Cipher aes = Cipher.getInstance(AES_TRANSFORMATION);
        aes.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] plaintext = aes.doFinal(aesCiphertext);

        return json.readValue(plaintext, PaymentInstruction.class);
    }

    /** Convenience overload: canonical-decode a base64 string, then decrypt. */
    public PaymentInstruction decrypt(String base64Ciphertext, String keyId) throws Exception {
        return decrypt(decodeCanonical(base64Ciphertext), keyId);
    }
}
