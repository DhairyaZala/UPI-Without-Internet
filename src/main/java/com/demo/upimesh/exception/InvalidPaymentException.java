package com.demo.upimesh.exception;

/**
 * The payment is permanently unacceptable (bad signature, unknown account, over the
 * limit...). Retrying the same packet will never help, so the idempotency claim is kept.
 */
public class InvalidPaymentException extends RuntimeException {
    private final String reason;

    public InvalidPaymentException(String reason) {
        super(reason);
        this.reason = reason;
    }

    public String getReason() { return reason; }
}
