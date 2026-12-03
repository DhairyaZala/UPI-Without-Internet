package com.demo.upimesh.service;

import com.demo.upimesh.exception.DuplicatePaymentException;
import com.demo.upimesh.exception.InvalidPaymentException;
import com.demo.upimesh.model.Account;
import com.demo.upimesh.model.AccountRepository;
import com.demo.upimesh.model.PaymentInstruction;
import com.demo.upimesh.model.Transaction;
import com.demo.upimesh.model.TransactionRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.math.BigDecimal;
import java.time.Instant;

/**
 * Where the actual ledger update happens. Wrapped in a DB transaction so either
 * BOTH the debit and credit happen, or neither does.
 *
 * The @Version column on Account gives us optimistic locking - if two DIFFERENT
 * payments from the same sender settle concurrently, the loser fails with an
 * optimistic-locking exception rather than corrupting the balance. The caller
 * (BridgeIngestionService) retries that case, so no valid payment is lost.
 *
 * Durable duplicate protection lives HERE, in the database, not only in the
 * in-memory idempotency cache:
 *   - unique packetHash   -> the exact same packet bytes
 *   - unique (sender, nonce) -> the same signed payment, even if re-encrypted
 * The cache is just a fast path in front of these.
 *
 * Design decision: an insufficient-funds payment is recorded as REJECTED and its
 * hash/nonce are consumed, so the same packet is never retried automatically.
 * The sender must create a new payment. (Documented trade-off: the receiver has
 * no recourse - see the README limitations.)
 */
@Service
public class SettlementService {

    private static final Logger log = LoggerFactory.getLogger(SettlementService.class);

    @Autowired private AccountRepository accounts;
    @Autowired private TransactionRepository transactions;

    @Transactional
    public Transaction settle(PaymentInstruction instruction, String packetHash,
                              String bridgeNodeId, int hopCount) {

        // ---- durable duplicate checks (survive restarts / cache loss) ----
        if (transactions.existsByPacketHash(packetHash)) {
            throw new DuplicatePaymentException("packet");
        }
        if (transactions.existsBySenderVpaAndNonce(instruction.getSenderVpa(), instruction.getNonce())) {
            throw new DuplicatePaymentException("nonce");
        }

        Account sender = accounts.findById(instruction.getSenderVpa())
                .orElseThrow(() -> new InvalidPaymentException("unknown_sender"));

        Account receiver = accounts.findById(instruction.getReceiverVpa())
                .orElseThrow(() -> new InvalidPaymentException("unknown_receiver"));

        BigDecimal amount = instruction.getAmount();
        if (amount.signum() <= 0) {
            throw new InvalidPaymentException("invalid_amount");
        }

        if (sender.getBalance().compareTo(amount) < 0) {
            log.warn("Insufficient balance: {} has ₹{}, tried to send ₹{}",
                    sender.getVpa(), sender.getBalance(), amount);
            return recordRejected(instruction, packetHash, bridgeNodeId, hopCount);
        }

        sender.setBalance(sender.getBalance().subtract(amount));
        receiver.setBalance(receiver.getBalance().add(amount));
        accounts.save(sender);
        accounts.save(receiver);

        Transaction tx = new Transaction();
        tx.setPacketHash(packetHash);
        tx.setSenderVpa(instruction.getSenderVpa());
        tx.setReceiverVpa(instruction.getReceiverVpa());
        tx.setNonce(instruction.getNonce());
        tx.setDeviceId(instruction.getDeviceId());
        tx.setAmount(amount);
        tx.setSignedAt(Instant.ofEpochMilli(instruction.getSignedAt()));
        tx.setSettledAt(Instant.now());
        tx.setBridgeNodeId(bridgeNodeId);
        tx.setHopCount(hopCount);
        tx.setStatus(Transaction.Status.SETTLED);
        transactions.save(tx);

        log.info("SETTLED ₹{} from {} to {} (packetHash={}, bridge={}, hops={})",
                amount, sender.getVpa(), receiver.getVpa(),
                packetHash.substring(0, 12) + "...", bridgeNodeId, hopCount);

        return tx;
    }

    private Transaction recordRejected(PaymentInstruction instruction, String packetHash,
                                       String bridgeNodeId, int hopCount) {
        Transaction tx = new Transaction();
        tx.setPacketHash(packetHash);
        tx.setSenderVpa(instruction.getSenderVpa());
        tx.setReceiverVpa(instruction.getReceiverVpa());
        tx.setNonce(instruction.getNonce());
        tx.setDeviceId(instruction.getDeviceId());
        tx.setAmount(instruction.getAmount());
        tx.setSignedAt(Instant.ofEpochMilli(instruction.getSignedAt()));
        tx.setSettledAt(Instant.now());
        tx.setBridgeNodeId(bridgeNodeId);
        tx.setHopCount(hopCount);
        tx.setStatus(Transaction.Status.REJECTED);
        return transactions.save(tx);
    }
}
