package com.demo.upimesh.controller;

import com.demo.upimesh.crypto.ServerKeyHolder;
import com.demo.upimesh.model.*;
import com.demo.upimesh.service.*;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.math.BigDecimal;
import java.util.*;

/**
 * Public REST surface.
 *
 * The endpoints split into groups:
 *   /api/server-key        -> the server's CURRENT public key + keyId (phones cache this while online)
 *   /api/devices/register  -> enroll a phone's signing key (needs a one-time enrollment code)
 *   /api/bridge/ingest     -> THE real production endpoint a real bridge node would hit
 *   /api/demo/*, /api/mesh/* -> simulator endpoints; only active when
 *                              upi.mesh.demo-endpoints-enabled=true (default true for the demo,
 *                              set to false for anything that is not a local demo)
 *   /api/accounts, /api/transactions -> for the dashboard
 */
@RestController
@RequestMapping("/api")
public class ApiController {

    private static final int MAX_HOP_COUNT = 32;
    private static final int MAX_NODE_ID_LEN = 64;

    @Autowired private ServerKeyHolder serverKey;
    @Autowired private DemoService demo;
    @Autowired private DeviceService deviceService;
    @Autowired private MeshSimulatorService mesh;
    @Autowired private BridgeIngestionService bridge;
    @Autowired private AccountRepository accountRepo;
    @Autowired private TransactionRepository txRepo;
    @Autowired private IdempotencyService idempotency;
    @Autowired private RateLimiter rateLimiter;

    @Value("${upi.mesh.demo-endpoints-enabled:true}")
    private boolean demoEnabled;

    /** Demo/simulator endpoints pretend not to exist when switched off. */
    private void requireDemo() {
        if (!demoEnabled) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
    }

    // ------------------------------------------------------------------ key

    @GetMapping("/server-key")
    public Map<String, String> getServerPublicKey() {
        return Map.of(
                "keyId", serverKey.getCurrentKeyId(),
                "publicKey", serverKey.getPublicKeyBase64(),
                "algorithm", "RSA-2048 / OAEP-SHA256",
                "hybridScheme", "RSA-OAEP encrypts an AES-256-GCM session key"
        );
    }

    // -------------------------------------------------------------- devices

    public static class RegisterDeviceRequest {
        public String deviceId;
        public String vpa;
        public String publicKey;       // base64 X.509 SubjectPublicKeyInfo, EC P-256
        public String enrollmentCode;
    }

    @PostMapping("/devices/register")
    public Map<String, Object> registerDevice(@RequestBody RegisterDeviceRequest req) {
        Device d = deviceService.register(req.deviceId, req.vpa, req.publicKey, req.enrollmentCode);
        return Map.of("deviceId", d.getDeviceId(), "vpa", d.getVpa(), "registered", true);
    }

    // ---------------------------------------------------------------- demo

    /**
     * Demo helper: stands in for "the bank verified you and gave you a one-time code".
     */
    @PostMapping("/demo/enrollment-code")
    public Map<String, String> demoEnrollmentCode(@RequestParam String vpa) {
        requireDemo();
        return Map.of("vpa", vpa, "enrollmentCode", deviceService.issueEnrollmentCode(vpa));
    }

    /**
     * Demo helper: build a signed + encrypted packet on the server (simulating a sender phone)
     * and inject it into the mesh at the given device.
     */
    @PostMapping("/demo/send")
    public ResponseEntity<?> demoSend(@RequestBody DemoSendRequest req) throws Exception {
        requireDemo();
        MeshPacket packet = demo.createPacket(
                req.senderVpa, req.receiverVpa, req.amount, req.pin,
                req.ttl == null ? 5 : req.ttl);

        String startDevice = req.startDevice == null ? "phone-alice" : req.startDevice;
        mesh.inject(startDevice, packet);

        return ResponseEntity.ok(Map.of(
                "packetId", packet.getPacketId(),
                "keyId", packet.getKeyId(),
                "ciphertextPreview", packet.getCiphertext().substring(0, 64) + "...",
                "ttl", packet.getTtl(),
                "injectedAt", startDevice
        ));
    }

    public static class DemoSendRequest {
        public String senderVpa;
        public String receiverVpa;
        public BigDecimal amount;
        public String pin; // ignored - kept only for the old dashboard form
        public Integer ttl;
        public String startDevice;
    }

    // -------------------------------------------------------------- mesh sim

    @GetMapping("/mesh/state")
    public Map<String, Object> meshState() {
        requireDemo();
        List<Map<String, Object>> deviceData = new ArrayList<>();
        for (VirtualDevice d : mesh.getDevices()) {
            deviceData.add(Map.of(
                    "deviceId", d.getDeviceId(),
                    "hasInternet", d.hasInternet(),
                    "packetCount", d.packetCount(),
                    "packetIds", d.getHeldPackets().stream()
                            .map(p -> p.getPacketId().substring(0, 8))
                            .toList()
            ));
        }
        return Map.of(
                "devices", deviceData,
                "idempotencyCacheSize", idempotency.size()
        );
    }

    @PostMapping("/mesh/gossip")
    public Map<String, Object> meshGossip() {
        requireDemo();
        MeshSimulatorService.GossipResult r = mesh.gossipOnce();
        return Map.of(
                "transfers", r.transfers(),
                "deviceCounts", r.deviceCounts()
        );
    }

    /**
     * "All bridge nodes simultaneously walk outside and get 4G."
     * They all upload everything they hold to the ingestion pipeline, in parallel,
     * which is what exercises the duplicate-storm case.
     */
    @PostMapping("/mesh/flush")
    public Map<String, Object> meshFlush() {
        requireDemo();
        List<MeshSimulatorService.BridgeUpload> uploads = mesh.collectBridgeUploads();

        List<Map<String, Object>> results = new ArrayList<>();
        uploads.parallelStream().forEach(up -> {
            MeshPacket p = up.packet();
            int hops = Math.max(0, p.getInitialTtl() - p.getTtl());
            BridgeIngestionService.IngestResult r = bridge.ingest(p, up.bridgeNodeId(), hops);
            synchronized (results) {
                results.add(Map.of(
                        "bridgeNode", up.bridgeNodeId(),
                        "packetId", p.getPacketId().substring(0, 8),
                        "outcome", r.outcome(),
                        "reason", r.reason() == null ? "" : r.reason(),
                        "transactionId", r.transactionId() == null ? -1 : r.transactionId()
                ));
            }
        });

        return Map.of(
                "uploadsAttempted", uploads.size(),
                "results", results
        );
    }

    /**
     * Clears the simulated mesh AND the in-memory idempotency cache.
     * Safe now because the database (packet hash + sender/nonce unique constraints)
     * remains the durable authority, so clearing the cache cannot enable a replay.
     */
    @PostMapping("/mesh/reset")
    public Map<String, Object> meshReset() {
        requireDemo();
        mesh.resetMesh();
        idempotency.clear();
        return Map.of("status", "mesh and idempotency cache cleared");
    }

    // -------------------------------------------------------------- bridge

    /**
     * THE PRODUCTION ENDPOINT.
     * In a real deployment, the phone's bridge logic POSTs here whenever the device has
     * internet and is holding mesh packets.
     *
     * NOTE: X-Bridge-Node-Id and X-Hop-Count are unauthenticated hints used for logging
     * and analytics only. Nothing security-relevant depends on them. Real bridge
     * authentication (mTLS / app attestation) is out of scope for this demo.
     */
    @PostMapping("/bridge/ingest")
    public ResponseEntity<?> ingest(
            @RequestBody MeshPacket packet,
            HttpServletRequest request,
            @RequestHeader(value = "X-Bridge-Node-Id", defaultValue = "unknown") String bridgeNodeId,
            @RequestHeader(value = "X-Hop-Count", defaultValue = "0") int hopCount) {

        if (!rateLimiter.tryAcquire(request.getRemoteAddr())) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("outcome", "RATE_LIMITED"));
        }

        if (bridgeNodeId.length() > MAX_NODE_ID_LEN) {
            bridgeNodeId = bridgeNodeId.substring(0, MAX_NODE_ID_LEN);
        }
        hopCount = Math.max(0, Math.min(hopCount, MAX_HOP_COUNT));

        BridgeIngestionService.IngestResult r = bridge.ingest(packet, bridgeNodeId, hopCount);
        return ResponseEntity.ok(r);
    }

    // ------------------------------------------------------------- accounts

    @GetMapping("/accounts")
    public List<Account> listAccounts() {
        return accountRepo.findAll();
    }

    @GetMapping("/transactions")
    public List<Transaction> listTransactions() {
        return txRepo.findTop20ByOrderByIdDesc();
    }
}
