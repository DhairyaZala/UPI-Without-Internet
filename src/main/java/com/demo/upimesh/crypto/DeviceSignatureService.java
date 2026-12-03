package com.demo.upimesh.crypto;

import com.demo.upimesh.model.PaymentInstruction;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Signs and verifies payment instructions with the sender device's EC P-256 key.
 *
 * Signature format: ECDSA with SHA-256, IEEE P1363 encoding (raw r||s, 64 bytes).
 * This is exactly what the browser/Android WebCrypto "ECDSA" API produces, so a
 * React or mobile client can sign with crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"}, ...)
 * and the server verifies it with Java's "SHA256withECDSAinP1363Format".
 *
 * What is signed - a canonical, unambiguous text (fields joined by '\n'):
 *
 *   UPIMESH-v1
 *   senderVpa
 *   receiverVpa
 *   amount        (BigDecimal stripTrailingZeros().toPlainString(), e.g. "100.5", "100")
 *   nonce
 *   signedAt      (epoch millis, decimal)
 *   deviceId
 *
 * Clients MUST build this string exactly the same way. The domain prefix and the
 * deviceId are included so a signature cannot be reused in another context or
 * attributed to another device.
 */
@Service
public class DeviceSignatureService {

    private static final String SIG_ALGORITHM = "SHA256withECDSAinP1363Format";
    private static final int P256_SIGNATURE_BYTES = 64;

    public String canonicalString(PaymentInstruction i) {
        return String.join("\n",
                "UPIMESH-v1",
                i.getSenderVpa(),
                i.getReceiverVpa(),
                i.getAmount().stripTrailingZeros().toPlainString(),
                i.getNonce(),
                String.valueOf(i.getSignedAt()),
                i.getDeviceId());
    }

    /** Used by the demo "phones" (and tests) to sign. Real phones do this on-device. */
    public String sign(PrivateKey devicePrivateKey, PaymentInstruction i) throws Exception {
        Signature s = Signature.getInstance(SIG_ALGORITHM);
        s.initSign(devicePrivateKey);
        s.update(canonicalString(i).getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(s.sign());
    }

    /** @return true only if the signature is well-formed and valid for this instruction. Never throws. */
    public boolean verify(String devicePublicKeyBase64, PaymentInstruction i) {
        try {
            byte[] sig = Base64.getDecoder().decode(i.getSignature());
            if (sig.length != P256_SIGNATURE_BYTES) return false;
            PublicKey pub = parsePublicKey(devicePublicKeyBase64);
            Signature s = Signature.getInstance(SIG_ALGORITHM);
            s.initVerify(pub);
            s.update(canonicalString(i).getBytes(StandardCharsets.UTF_8));
            return s.verify(sig);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Parse and sanity-check a device public key: must be an EC key on a 256-bit curve.
     * @throws IllegalArgumentException if it is not.
     */
    public PublicKey parsePublicKey(String base64) {
        try {
            byte[] der = Base64.getDecoder().decode(base64);
            PublicKey key = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der));
            if (!(key instanceof ECPublicKey ec) || ec.getParams().getOrder().bitLength() != 256) {
                throw new IllegalArgumentException("device key must be EC P-256");
            }
            return key;
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("invalid device public key", e);
        }
    }
}
