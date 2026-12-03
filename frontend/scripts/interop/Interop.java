import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import java.util.regex.*;
import java.util.stream.*;

/**
 * Proves the browser (WebCrypto) and the server (JCA) speak the same wire format.
 * Uses the SAME JCA transformation strings as HybridCryptoService / DeviceSignatureService,
 * but has no Spring or Jackson dependency, so it runs with a plain `java Interop.java ...`.
 *
 *   gen    <dir>  writes a fresh RSA-2048 server keypair
 *   verify <dir>  decrypts every case-*.b64 the browser code produced and checks its signature
 */
public class Interop {

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[1]);
        if (args[0].equals("gen")) gen(dir); else verify(dir);
    }

    static void gen(Path dir) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        KeyPair kp = g.generateKeyPair();
        Files.writeString(dir.resolve("server.pub"), Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()));
        Files.writeString(dir.resolve("server.key"), Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded()));
    }

    static void verify(Path dir) throws Exception {
        PrivateKey serverPriv = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(
                Base64.getDecoder().decode(Files.readString(dir.resolve("server.key")).trim())));
        PublicKey devicePub = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(
                Base64.getDecoder().decode(Files.readString(dir.resolve("device.pub")).trim())));

        List<Path> cases;
        try (Stream<Path> s = Files.list(dir)) {
            cases = s.filter(p -> p.getFileName().toString().matches("case-.*\\.b64")).sorted().collect(Collectors.toList());
        }

        int failures = 0;
        for (Path p : cases) {
            String b64 = Files.readString(p).trim();
            String name = p.getFileName().toString();
            try {
                byte[] all = Base64.getDecoder().decode(b64);
                String json = decrypt(all, serverPriv);

                String sender = field(json, "senderVpa", true);
                String receiver = field(json, "receiverVpa", true);
                String amount = field(json, "amount", false);
                String nonce = field(json, "nonce", true);
                String signedAt = field(json, "signedAt", false);
                String deviceId = field(json, "deviceId", true);
                String signature = field(json, "signature", true);

                // Same canonical text as DeviceSignatureService.canonicalString()
                String canonical = String.join("\n", "UPIMESH-v1", sender, receiver,
                        new BigDecimal(amount).stripTrailingZeros().toPlainString(), nonce, signedAt, deviceId);

                byte[] sig = Base64.getDecoder().decode(signature);
                Signature v = Signature.getInstance("SHA256withECDSAinP1363Format");
                v.initVerify(devicePub);
                v.update(canonical.getBytes(StandardCharsets.UTF_8));
                boolean sigOk = sig.length == 64 && v.verify(sig);

                boolean canonicalB64 = Base64.getEncoder().encodeToString(all).equals(b64);
                boolean expectNonCanonical = name.contains("flipped");

                boolean ok = sigOk && (canonicalB64 != expectNonCanonical);
                System.out.printf("%s %s  amount=%s -> canonical \"%s\"  signature=%s  strict-base64=%s%n",
                        ok ? "PASS" : "FAIL", name, amount, canonical.split("\n")[3], sigOk, canonicalB64);
                if (!ok) failures++;
            } catch (Exception e) {
                System.out.println("FAIL " + name + "  " + e);
                failures++;
            }
        }
        if (cases.isEmpty()) { System.out.println("FAIL no cases found"); failures++; }
        System.exit(failures == 0 ? 0 : 1);
    }

    static String decrypt(byte[] all, PrivateKey priv) throws Exception {
        byte[] wrapped = Arrays.copyOfRange(all, 0, 256);
        byte[] iv = Arrays.copyOfRange(all, 256, 268);
        byte[] ct = Arrays.copyOfRange(all, 268, all.length);

        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        rsa.init(Cipher.DECRYPT_MODE, priv, new OAEPParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
        byte[] aesKey = rsa.doFinal(wrapped);

        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(128, iv));
        return new String(aes.doFinal(ct), StandardCharsets.UTF_8);
    }

    static String field(String json, String name, boolean quoted) {
        Pattern p = Pattern.compile("\"" + name + "\":" + (quoted ? "\"([^\"]*)\"" : "([0-9.]+)"));
        Matcher m = p.matcher(json);
        if (!m.find()) throw new IllegalStateException("missing field " + name);
        return m.group(1);
    }
}
