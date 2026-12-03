package com.demo.upimesh.model;

import java.math.BigDecimal;

/**
 * The actual payment instruction. After the server decrypts MeshPacket.ciphertext,
 * it gets one of these.
 *
 * Security-relevant fields:
 *   - deviceId + signature: the sender's registered device signs the canonical form
 *            of the other fields with its private key (ECDSA P-256). This is what
 *            proves WHO created the payment. Encryption alone does not.
 *   - nonce: unique per payment intent. The server stores (senderVpa, nonce) with a
 *            unique constraint, so the same signed payment can never settle twice,
 *            even if it is re-encrypted into a completely different ciphertext.
 *   - signedAt: lets the server reject stale packets (freshness window).
 *
 * There is deliberately NO PIN field. A real UPI PIN is never sent to a
 * third-party backend; it is verified by the issuing bank through NPCI. A hashed
 * 4-6 digit PIN would also be trivially brute-forceable.
 */
public class PaymentInstruction {

    private String senderVpa;
    private String receiverVpa;
    private BigDecimal amount;
    private String nonce;     // UUID, unique per payment intent
    private Long signedAt;    // epoch millis, when sender signed
    private String deviceId;  // registered device that produced the signature
    private String signature; // base64, ECDSA P-256 SHA-256, IEEE P1363 (r||s) format

    public PaymentInstruction() {}

    public PaymentInstruction(String senderVpa, String receiverVpa, BigDecimal amount,
                              String nonce, Long signedAt, String deviceId, String signature) {
        this.senderVpa = senderVpa;
        this.receiverVpa = receiverVpa;
        this.amount = amount;
        this.nonce = nonce;
        this.signedAt = signedAt;
        this.deviceId = deviceId;
        this.signature = signature;
    }

    public String getSenderVpa() { return senderVpa; }
    public void setSenderVpa(String senderVpa) { this.senderVpa = senderVpa; }

    public String getReceiverVpa() { return receiverVpa; }
    public void setReceiverVpa(String receiverVpa) { this.receiverVpa = receiverVpa; }

    public BigDecimal getAmount() { return amount; }
    public void setAmount(BigDecimal amount) { this.amount = amount; }

    public String getNonce() { return nonce; }
    public void setNonce(String nonce) { this.nonce = nonce; }

    public Long getSignedAt() { return signedAt; }
    public void setSignedAt(Long signedAt) { this.signedAt = signedAt; }

    public String getDeviceId() { return deviceId; }
    public void setDeviceId(String deviceId) { this.deviceId = deviceId; }

    public String getSignature() { return signature; }
    public void setSignature(String signature) { this.signature = signature; }
}
