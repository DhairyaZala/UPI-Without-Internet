package com.demo.upimesh;

import com.demo.upimesh.crypto.DeviceSignatureService;
import com.demo.upimesh.crypto.ServerKeyHolder;
import com.demo.upimesh.model.AccountRepository;
import com.demo.upimesh.model.MeshPacket;
import com.demo.upimesh.model.PaymentInstruction;
import com.demo.upimesh.service.BridgeIngestionService;
import com.demo.upimesh.service.BridgeIngestionService.IngestResult;
import com.demo.upimesh.service.DemoService;
import com.demo.upimesh.service.IdempotencyService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.math.BigDecimal;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Regression tests for the flaws found in the design review:
 *   - non-canonical base64 variants bypassing dedup
 *   - unauthenticated / forged payments
 *   - nonce replay with a re-encrypted ciphertext
 *   - replay after the in-memory cache is lost
 *   - limits, stale/future packets, insufficient funds
 *   - key rotation with packets still in flight
 *   - concurrent payments from one sender must not be lost
 */
@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:hardeningtest;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "upi.mesh.key-store-dir=target/test-keys-hardening"
})
class SecurityHardeningTest {

    private static final String ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    @Autowired private DemoService demo;
    @Autowired private BridgeIngestionService bridge;
    @Autowired private IdempotencyService idempotency;
    @Autowired private AccountRepository accounts;
    @Autowired private ServerKeyHolder serverKey;
    @Autowired private DeviceSignatureService signatures;

    @BeforeEach
    void clearCache() {
        idempotency.clear();
    }

    private BigDecimal balance(String vpa) {
        return accounts.findById(vpa).orElseThrow().getBalance();
    }

    private static void assertMoney(BigDecimal expected, BigDecimal actual) {
        assertEquals(0, expected.compareTo(actual), "expected " + expected + " but was " + actual);
    }

    // ------------------------------------------------------------------ base64 malleability

    @Test
    void trailingBase64BitVariantNeverSettlesTwice() throws Exception {
        // Find a packet whose base64 ends in padding, i.e. has unused trailing bits we can flip.
        MeshPacket packet = null;
        BigDecimal amount = null;
        for (String a : List.of("10", "10.5", "10.55", "11", "11.5", "11.55", "12", "12.5", "12.55")) {
            MeshPacket candidate = demo.createPacket("alice@demo", "bob@demo", new BigDecimal(a), "1234", 5);
            if (candidate.getCiphertext().endsWith("=")) {
                packet = candidate;
                amount = new BigDecimal(a);
                break;
            }
        }
        assertNotNull(packet, "could not construct a padded ciphertext for the test");

        String original = packet.getCiphertext();
        int idx = original.indexOf('=') - 1; // last data character: its low bit is unused by the decoder
        char flipped = ALPHABET.charAt(ALPHABET.indexOf(original.charAt(idx)) ^ 1);
        String variant = original.substring(0, idx) + flipped + original.substring(idx + 1);

        // Precondition: this really is a different string that Java decodes to the SAME bytes.
        assertNotEquals(original, variant);
        assertArrayEquals(Base64.getDecoder().decode(original), Base64.getDecoder().decode(variant));

        MeshPacket variantPacket = new MeshPacket();
        variantPacket.setPacketId(packet.getPacketId());
        variantPacket.setTtl(packet.getTtl());
        variantPacket.setInitialTtl(packet.getInitialTtl());
        variantPacket.setCreatedAt(packet.getCreatedAt());
        variantPacket.setKeyId(packet.getKeyId());
        variantPacket.setCiphertext(variant);

        BigDecimal aliceBefore = balance("alice@demo");
        BigDecimal bobBefore = balance("bob@demo");

        assertEquals("SETTLED", bridge.ingest(packet, "bridge-1", 1).outcome());
        IngestResult second = bridge.ingest(variantPacket, "bridge-2", 1);
        assertEquals("INVALID", second.outcome());
        assertEquals("malformed_ciphertext", second.reason());

        assertMoney(aliceBefore.subtract(amount), balance("alice@demo"));
        assertMoney(bobBefore.add(amount), balance("bob@demo"));
    }

    // ------------------------------------------------------------------ authenticity

    @Test
    void forgedPaymentsAreRejected() throws Exception {
        BigDecimal aliceBefore = balance("alice@demo");

        // 1. Attacker signs with their own key but claims alice's registered device.
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        PaymentInstruction forged = new PaymentInstruction("alice@demo", "dave@demo", new BigDecimal("100.00"),
                UUID.randomUUID().toString(), Instant.now().toEpochMilli(), "demo-alice", null);
        forged.setSignature(signatures.sign(gen.generateKeyPair().getPrivate(), forged));
        IngestResult r1 = bridge.ingest(demo.wrap(forged, 5), "evil", 1);
        assertEquals("INVALID", r1.outcome());
        assertEquals("bad_signature", r1.reason());

        // 2. Device id that was never registered.
        PaymentInstruction unknown = new PaymentInstruction("alice@demo", "dave@demo", new BigDecimal("100.00"),
                UUID.randomUUID().toString(), Instant.now().toEpochMilli(), "evil-device", "AAAA");
        IngestResult r2 = bridge.ingest(demo.wrap(unknown, 5), "evil", 1);
        assertEquals("unknown_device", r2.reason());

        // 3. Bob's registered device cannot be used to spend Alice's money.
        PaymentInstruction wrongOwner = new PaymentInstruction("alice@demo", "dave@demo", new BigDecimal("100.00"),
                UUID.randomUUID().toString(), Instant.now().toEpochMilli(), demo.demoDeviceId("bob@demo"), "AAAA");
        IngestResult r3 = bridge.ingest(demo.wrap(wrongOwner, 5), "evil", 1);
        assertEquals("device_sender_mismatch", r3.reason());

        // 4. No signature at all.
        PaymentInstruction unsigned = new PaymentInstruction("alice@demo", "dave@demo", new BigDecimal("100.00"),
                UUID.randomUUID().toString(), Instant.now().toEpochMilli(), "demo-alice", null);
        IngestResult r4 = bridge.ingest(demo.wrap(unsigned, 5), "evil", 1);
        assertEquals("malformed_instruction", r4.reason());

        // 5. A genuine signature, then the amount is altered before encryption.
        PaymentInstruction tampered = demo.buildSignedInstruction("alice@demo", "dave@demo",
                new BigDecimal("100.00"), UUID.randomUUID().toString(), Instant.now().toEpochMilli());
        tampered.setAmount(new BigDecimal("900.00"));
        IngestResult r5 = bridge.ingest(demo.wrap(tampered, 5), "evil", 1);
        assertEquals("bad_signature", r5.reason());

        assertMoney(aliceBefore, balance("alice@demo"));
    }

    // ------------------------------------------------------------------ replay / duplicates

    @Test
    void sameSignedPaymentReEncryptedIsADuplicate() throws Exception {
        PaymentInstruction signed = demo.buildSignedInstruction("carol@demo", "bob@demo",
                new BigDecimal("75.00"), UUID.randomUUID().toString(), Instant.now().toEpochMilli());

        MeshPacket first = demo.wrap(signed, 5);
        MeshPacket second = demo.wrap(signed, 5); // fresh AES key + IV => completely different ciphertext
        assertNotEquals(first.getCiphertext(), second.getCiphertext());

        BigDecimal carolBefore = balance("carol@demo");

        assertEquals("SETTLED", bridge.ingest(first, "b1", 1).outcome());
        assertEquals("DUPLICATE_DROPPED", bridge.ingest(second, "b2", 1).outcome());

        assertMoney(carolBefore.subtract(new BigDecimal("75.00")), balance("carol@demo"));
    }

    @Test
    void replayAfterCacheLossIsStillADuplicate() throws Exception {
        MeshPacket packet = demo.createPacket("carol@demo", "bob@demo", new BigDecimal("20.00"), "x", 5);
        BigDecimal carolBefore = balance("carol@demo");

        assertEquals("SETTLED", bridge.ingest(packet, "b1", 1).outcome());
        idempotency.clear(); // simulates a restart or the reset endpoint
        assertEquals("DUPLICATE_DROPPED", bridge.ingest(packet, "b1", 1).outcome());

        assertMoney(carolBefore.subtract(new BigDecimal("20.00")), balance("carol@demo"));
    }

    @Test
    void releasedClaimAllowsRetry() {
        assertTrue(idempotency.claim("h1"));
        assertFalse(idempotency.claim("h1"));
        idempotency.release("h1");
        assertTrue(idempotency.claim("h1"));
    }

    // ------------------------------------------------------------------ limits & freshness

    @Test
    void limitsAndSelfTransfersAreRejected() throws Exception {
        assertEquals("self_transfer", bridge.ingest(
                demo.createPacket("alice@demo", "alice@demo", new BigDecimal("10.00"), "x", 5), "b", 1).reason());
        assertEquals("amount_exceeds_limit", bridge.ingest(
                demo.createPacket("alice@demo", "bob@demo", new BigDecimal("2000.01"), "x", 5), "b", 1).reason());
        assertEquals("invalid_amount_precision", bridge.ingest(
                demo.createPacket("alice@demo", "bob@demo", new BigDecimal("1.005"), "x", 5), "b", 1).reason());
        assertEquals("invalid_amount", bridge.ingest(
                demo.createPacket("alice@demo", "bob@demo", new BigDecimal("-5.00"), "x", 5), "b", 1).reason());
        assertEquals("invalid_amount", bridge.ingest(
                demo.createPacket("alice@demo", "bob@demo", new BigDecimal("1E+99"), "x", 5), "b", 1).reason());
    }

    @Test
    void staleAndFutureDatedPacketsAreRejected() throws Exception {
        long now = Instant.now().toEpochMilli();
        MeshPacket stale = demo.createPacket("alice@demo", "bob@demo", new BigDecimal("5.00"),
                UUID.randomUUID().toString(), now - 25L * 3600 * 1000, 5);
        MeshPacket future = demo.createPacket("alice@demo", "bob@demo", new BigDecimal("5.00"),
                UUID.randomUUID().toString(), now + 10L * 60 * 1000, 5);

        assertEquals("stale_packet", bridge.ingest(stale, "b", 1).reason());
        assertEquals("future_dated", bridge.ingest(future, "b", 1).reason());
    }

    @Test
    void insufficientFundsIsRejectedAndNeverRetriedAutomatically() throws Exception {
        // Dave starts with 500; 1999 is within the per-payment cap but far over his balance.
        BigDecimal daveBefore = balance("dave@demo");
        MeshPacket packet = demo.createPacket("dave@demo", "carol@demo", new BigDecimal("1999.00"), "x", 5);

        IngestResult first = bridge.ingest(packet, "b", 1);
        assertEquals("REJECTED", first.outcome());          // not mislabelled as SETTLED
        assertMoney(daveBefore, balance("dave@demo"));

        assertEquals("DUPLICATE_DROPPED", bridge.ingest(packet, "b", 1).outcome());
    }

    // ------------------------------------------------------------------ key rotation

    @Test
    void packetEncryptedBeforeRotationStillSettlesAfterIt() throws Exception {
        MeshPacket old = demo.createPacket("carol@demo", "bob@demo", new BigDecimal("15.00"), "x", 5);
        String oldKeyId = old.getKeyId();

        String newKeyId = serverKey.rotate();
        assertNotEquals(oldKeyId, newKeyId);
        assertEquals(newKeyId, demo.createPacket("carol@demo", "bob@demo", new BigDecimal("1.00"), "x", 5).getKeyId());

        assertEquals("SETTLED", bridge.ingest(old, "b", 1).outcome());
    }

    @Test
    void unknownKeyIdIsRejected() throws Exception {
        MeshPacket packet = demo.createPacket("alice@demo", "bob@demo", new BigDecimal("5.00"), "x", 5);
        packet.setKeyId("deadbeefdeadbeef");
        assertEquals("unknown_key", bridge.ingest(packet, "b", 1).reason());
    }

    // ------------------------------------------------------------------ concurrency

    @Test
    void concurrentDifferentPaymentsFromOneSenderAreNeverLost() throws Exception {
        final int n = 4;
        BigDecimal carolBefore = balance("carol@demo");
        BigDecimal daveBefore = balance("dave@demo");

        List<MeshPacket> packets = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            packets.add(demo.createPacket("carol@demo", "dave@demo", new BigDecimal("1.00"), "x", 5));
        }

        ExecutorService pool = Executors.newFixedThreadPool(n);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<IngestResult>> futures = new ArrayList<>();
        for (MeshPacket p : packets) {
            futures.add(pool.submit(() -> {
                start.await();
                return bridge.ingest(p, "bridge", 1);
            }));
        }
        start.countDown();

        for (int i = 0; i < n; i++) {
            IngestResult r = futures.get(i).get(10, TimeUnit.SECONDS);
            // Under contention a payment may be told to come back later - but never silently dropped.
            assertTrue(r.outcome().equals("SETTLED") || r.outcome().equals("RETRY_LATER"),
                    "unexpected outcome " + r.outcome() + " / " + r.reason());
            if (r.outcome().equals("RETRY_LATER")) {
                assertEquals("SETTLED", bridge.ingest(packets.get(i), "bridge", 1).outcome(),
                        "a RETRY_LATER packet must succeed when re-uploaded");
            }
        }
        pool.shutdown();

        BigDecimal total = new BigDecimal(n);
        assertMoney(carolBefore.subtract(total), balance("carol@demo"));
        assertMoney(daveBefore.add(total), balance("dave@demo"));
    }
}
