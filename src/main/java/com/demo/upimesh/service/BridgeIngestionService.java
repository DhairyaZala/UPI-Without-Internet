package com.demo.upimesh.service;

import com.demo.upimesh.crypto.HybridCryptoService;
import com.demo.upimesh.exception.DuplicatePaymentException;
import com.demo.upimesh.exception.InvalidPaymentException;
import com.demo.upimesh.model.MeshPacket;
import com.demo.upimesh.model.PaymentInstruction;
import com.demo.upimesh.model.Transaction;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.stereotype.Service;

import java.time.Instant;

/**
 * Orchestrates the full server-side pipeline for one inbound packet from a bridge node:
 *
 *   1. Strictly decode the ciphertext (canonical base64 only) and hash the DECODED bytes.
 *   2. Claim that hash in the idempotency cache. Already claimed => duplicate, drop.
 *   3. Decrypt with the server key named by packet.keyId.
 *   4. Validate the instruction: shape, limits, and the sender device's signature.
 *   5. Freshness check (signedAt window).
 *   6. Settle in one DB transaction (durable duplicate checks + debit + credit + ledger),
 *      retrying a few times if a concurrent payment from the same sender wins the race.
 *
 * Outcomes:
 *   SETTLED / REJECTED  - recorded in the ledger (REJECTED = e.g. insufficient funds)
 *   DUPLICATE_DROPPED   - already processed
 *   INVALID             - permanently unacceptable; do not resend
 *   RETRY_LATER         - temporary server-side problem; the claim was released,
 *                         so the SAME packet may safely be uploaded again
 */
@Service
public class BridgeIngestionService {

    private static final Logger log = LoggerFactory.getLogger(BridgeIngestionService.class);
    private static final int MAX_SETTLE_ATTEMPTS = 3;

    @Autowired private HybridCryptoService crypto;
    @Autowired private IdempotencyService idempotency;
    @Autowired private PaymentValidationService validator;
    @Autowired private SettlementService settlement;

    @Value("${upi.mesh.packet-max-age-seconds:86400}")
    private long maxAgeSeconds;

    public IngestResult ingest(MeshPacket packet, String bridgeNodeId, int hopCount) {
        String packetHash = "?";
        boolean claimed = false;
        try {
            if (packet == null || packet.getCiphertext() == null || packet.getKeyId() == null) {
                return IngestResult.invalid(packetHash, "malformed_packet");
            }

            // ---- 1. strict decode + hash of the decoded bytes ----
            byte[] raw;
            try {
                raw = crypto.decodeCanonical(packet.getCiphertext());
            } catch (IllegalArgumentException e) {
                return IngestResult.invalid(packetHash, "malformed_ciphertext");
            }
            packetHash = crypto.sha256Hex(raw);
            String shortHash = packetHash.substring(0, 12) + "...";

            // ---- 2. idempotency gate ----
            if (!idempotency.claim(packetHash)) {
                log.info("DUPLICATE packet {} from bridge {} - dropped", shortHash, bridgeNodeId);
                return IngestResult.duplicate(packetHash);
            }
            claimed = true;

            // ---- 3. decrypt ----
            PaymentInstruction instruction;
            try {
                instruction = crypto.decrypt(raw, packet.getKeyId());
            } catch (HybridCryptoService.UnknownKeyException e) {
                log.warn("Packet {} names unknown keyId {}", shortHash, packet.getKeyId());
                return IngestResult.invalid(packetHash, "unknown_key");
            } catch (Exception e) {
                log.warn("Decryption failed for packet {}: {}", shortHash, e.getMessage());
                return IngestResult.invalid(packetHash, "decryption_failed");
            }

            // ---- 4. validate shape + limits + device signature ----
            validator.validate(instruction);

            // ---- 5. freshness (replay window) ----
            long ageSeconds = (Instant.now().toEpochMilli() - instruction.getSignedAt()) / 1000;
            if (ageSeconds > maxAgeSeconds) {
                log.warn("Packet {} too old ({}s), rejected", shortHash, ageSeconds);
                return IngestResult.invalid(packetHash, "stale_packet");
            }
            if (ageSeconds < -300) { // small clock-skew tolerance
                return IngestResult.invalid(packetHash, "future_dated");
            }

            // ---- 6. settle, retrying if a concurrent payment from the same sender won the race ----
            Transaction tx = null;
            for (int attempt = 1; tx == null; attempt++) {
                try {
                    tx = settlement.settle(instruction, packetHash, bridgeNodeId, hopCount);
                } catch (OptimisticLockingFailureException e) {
                    if (attempt >= MAX_SETTLE_ATTEMPTS) throw e;
                    log.debug("Optimistic lock conflict on packet {}, retry {}", shortHash, attempt);
                }
            }
            return IngestResult.recorded(packetHash, tx);

        } catch (InvalidPaymentException e) {
            log.warn("Packet {} invalid: {}", packetHash, e.getReason());
            return IngestResult.invalid(packetHash, e.getReason());
        } catch (DuplicatePaymentException | DataIntegrityViolationException e) {
            // Same packet or same (sender, nonce) already in the ledger - the DB is the final authority.
            log.info("Packet {} duplicate at DB level: {}", packetHash, e.getMessage());
            return IngestResult.duplicate(packetHash);
        } catch (Exception e) {
            // Anything else is treated as temporary: give the claim back so a retry is possible.
            log.error("Ingestion error for packet {}: {}", packetHash, e.getMessage(), e);
            if (claimed) {
                idempotency.release(packetHash);
            }
            return IngestResult.retryLater(packetHash);
        }
    }

    public record IngestResult(String outcome, String packetHash, String reason, Long transactionId) {
        /** SETTLED or REJECTED, whichever the ledger row says. */
        public static IngestResult recorded(String hash, Transaction tx) {
            return new IngestResult(tx.getStatus().name(), hash, null, tx.getId());
        }
        public static IngestResult duplicate(String hash) {
            return new IngestResult("DUPLICATE_DROPPED", hash, null, null);
        }
        public static IngestResult invalid(String hash, String reason) {
            return new IngestResult("INVALID", hash, reason, null);
        }
        public static IngestResult retryLater(String hash) {
            return new IngestResult("RETRY_LATER", hash, "temporary_failure", null);
        }
    }
}
