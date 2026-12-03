package com.demo.upimesh.exception;

/** This payment (same packet bytes, or same sender+nonce) was already recorded. */
public class DuplicatePaymentException extends RuntimeException {
    public DuplicatePaymentException(String what) {
        super("duplicate_" + what);
    }
}
