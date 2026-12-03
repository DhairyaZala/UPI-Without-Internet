package com.demo.upimesh.service;

import com.demo.upimesh.crypto.DeviceSignatureService;
import com.demo.upimesh.exception.InvalidPaymentException;
import com.demo.upimesh.model.Device;
import com.demo.upimesh.model.DeviceRepository;
import com.demo.upimesh.model.PaymentInstruction;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.math.BigDecimal;

/**
 * Stateless checks on a decrypted instruction: shape, limits, and - most importantly -
 * that a REGISTERED device belonging to the sender really signed it.
 *
 * Every failure throws {@link InvalidPaymentException} with a short reason code.
 */
@Service
public class PaymentValidationService {

    private static final int MAX_FIELD_LEN = 100;

    @Autowired private DeviceRepository devices;
    @Autowired private DeviceSignatureService signatures;

    @Value("${upi.mesh.max-amount:2000.00}")
    private BigDecimal maxAmount;

    public void validate(PaymentInstruction i) {
        // ---- shape ----
        if (blank(i.getSenderVpa()) || blank(i.getReceiverVpa()) || blank(i.getNonce())
                || blank(i.getDeviceId()) || blank(i.getSignature())
                || i.getAmount() == null || i.getSignedAt() == null) {
            throw new InvalidPaymentException("malformed_instruction");
        }
        if (i.getSenderVpa().length() > MAX_FIELD_LEN || i.getReceiverVpa().length() > MAX_FIELD_LEN
                || i.getNonce().length() > 64 || i.getDeviceId().length() > 64) {
            throw new InvalidPaymentException("malformed_instruction");
        }

        // ---- amount ----
        BigDecimal amount = i.getAmount();
        // Guard against absurd exponents (e.g. 1E+999999999) before doing any arithmetic on them.
        if (amount.scale() < -6 || amount.scale() > 20) {
            throw new InvalidPaymentException("invalid_amount");
        }
        if (amount.signum() <= 0) {
            throw new InvalidPaymentException("invalid_amount");
        }
        if (amount.stripTrailingZeros().scale() > 2) {
            throw new InvalidPaymentException("invalid_amount_precision");
        }
        if (amount.compareTo(maxAmount) > 0) {
            throw new InvalidPaymentException("amount_exceeds_limit");
        }

        if (i.getSenderVpa().equals(i.getReceiverVpa())) {
            throw new InvalidPaymentException("self_transfer");
        }

        // ---- authenticity: a registered, non-revoked device of the SENDER signed this ----
        Device device = devices.findById(i.getDeviceId())
                .orElseThrow(() -> new InvalidPaymentException("unknown_device"));
        if (device.isRevoked()) {
            throw new InvalidPaymentException("device_revoked");
        }
        if (!device.getVpa().equals(i.getSenderVpa())) {
            throw new InvalidPaymentException("device_sender_mismatch");
        }
        if (!signatures.verify(device.getPublicKey(), i)) {
            throw new InvalidPaymentException("bad_signature");
        }
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }
}
