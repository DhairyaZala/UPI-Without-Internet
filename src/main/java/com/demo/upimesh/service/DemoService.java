package com.demo.upimesh.service;

import com.demo.upimesh.crypto.DeviceSignatureService;
import com.demo.upimesh.crypto.HybridCryptoService;
import com.demo.upimesh.crypto.ServerKeyHolder;
import com.demo.upimesh.model.Account;
import com.demo.upimesh.model.AccountRepository;
import com.demo.upimesh.model.Device;
import com.demo.upimesh.model.DeviceRepository;
import com.demo.upimesh.model.MeshPacket;
import com.demo.upimesh.model.PaymentInstruction;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.math.BigDecimal;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Demo helper that:
 *   - seeds demo accounts on startup
 *   - gives each demo account a simulated "phone": an EC P-256 keypair whose public
 *     half is registered in the devices table (exactly what a real phone would do
 *     during online enrollment) and whose private half stays here, in memory
 *   - simulates "sender phone creates a signed, encrypted packet"
 *
 * The React/mobile client replaces this: it holds its own private key and signs
 * and encrypts in the browser, so the server never sees the key.
 */
@Service
public class DemoService {

    private static final Logger log = LoggerFactory.getLogger(DemoService.class);

    private record DemoPhone(String deviceId, PrivateKey privateKey) {}

    private final Map<String, DemoPhone> phonesByVpa = new ConcurrentHashMap<>();

    @Autowired private AccountRepository accounts;
    @Autowired private DeviceRepository devices;
    @Autowired private HybridCryptoService crypto;
    @Autowired private DeviceSignatureService signatures;
    @Autowired private ServerKeyHolder serverKey;

    @PostConstruct
    public void seedAccounts() throws Exception {
        if (accounts.count() == 0) {
            accounts.save(new Account("alice@demo", "Alice",   new BigDecimal("5000.00")));
            accounts.save(new Account("bob@demo",   "Bob",     new BigDecimal("1000.00")));
            accounts.save(new Account("carol@demo", "Carol",   new BigDecimal("2500.00")));
            accounts.save(new Account("dave@demo",  "Dave",    new BigDecimal("500.00")));
            log.info("Seeded 4 demo accounts");
        }

        // Demo phones get fresh keys every start; upserting the device row keeps DB and memory in sync.
        for (String vpa : List.of("alice@demo", "bob@demo", "carol@demo", "dave@demo")) {
            if (accounts.existsById(vpa)) {
                registerDemoPhone(vpa);
            }
        }
    }

    private void registerDemoPhone(String vpa) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = gen.generateKeyPair();

        String deviceId = "demo-" + vpa.substring(0, vpa.indexOf('@'));
        String pubB64 = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
        devices.save(new Device(deviceId, vpa, pubB64)); // save() on an existing id = update
        phonesByVpa.put(vpa, new DemoPhone(deviceId, kp.getPrivate()));
    }

    public String demoDeviceId(String vpa) {
        return phone(vpa).deviceId();
    }

    private DemoPhone phone(String vpa) {
        DemoPhone p = phonesByVpa.get(vpa);
        if (p == null) {
            throw new IllegalArgumentException("No demo phone for " + vpa);
        }
        return p;
    }

    /**
     * Simulates the sender's phone:
     *   1. Build a PaymentInstruction with a fresh nonce + signedAt timestamp.
     *   2. Sign it with the phone's device key.
     *   3. Encrypt with the server's CURRENT public key (hybrid RSA+AES).
     *   4. Wrap in a MeshPacket carrying the keyId and a TTL.
     *
     * The {@code pin} argument is accepted only so the old dashboard keeps working;
     * it is intentionally ignored. A real UPI PIN is verified by the bank, never sent
     * to (or stored by) a backend like this.
     */
    public MeshPacket createPacket(String senderVpa, String receiverVpa,
                                   BigDecimal amount, String pin, int ttl) throws Exception {
        return createPacket(senderVpa, receiverVpa, amount, UUID.randomUUID().toString(),
                Instant.now().toEpochMilli(), ttl);
    }

    /** Same as above but with an explicit nonce / signedAt (used by tests to craft replays). */
    public MeshPacket createPacket(String senderVpa, String receiverVpa, BigDecimal amount,
                                   String nonce, long signedAtMillis, int ttl) throws Exception {
        return wrap(buildSignedInstruction(senderVpa, receiverVpa, amount, nonce, signedAtMillis), ttl);
    }

    public PaymentInstruction buildSignedInstruction(String senderVpa, String receiverVpa, BigDecimal amount,
                                                     String nonce, long signedAtMillis) throws Exception {
        DemoPhone phone = phone(senderVpa);
        PaymentInstruction instruction = new PaymentInstruction(
                senderVpa, receiverVpa, amount, nonce, signedAtMillis, phone.deviceId(), null);
        instruction.setSignature(signatures.sign(phone.privateKey(), instruction));
        return instruction;
    }

    /** Encrypt an instruction to the server's current key and wrap it as a mesh packet. */
    public MeshPacket wrap(PaymentInstruction instruction, int ttl) throws Exception {
        return wrap(instruction, ttl, serverKey.getCurrentKeyId());
    }

    public MeshPacket wrap(PaymentInstruction instruction, int ttl, String keyId) throws Exception {
        String ciphertext = crypto.encrypt(instruction, serverKey.getPublicKey(keyId));

        MeshPacket packet = new MeshPacket();
        packet.setPacketId(UUID.randomUUID().toString());
        packet.setTtl(ttl);
        packet.setInitialTtl(ttl);
        packet.setCreatedAt(Instant.now().toEpochMilli());
        packet.setKeyId(keyId);
        packet.setCiphertext(ciphertext);
        return packet;
    }
}
