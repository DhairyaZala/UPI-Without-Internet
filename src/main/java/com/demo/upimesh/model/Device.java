package com.demo.upimesh.model;

import jakarta.persistence.*;

import java.time.Instant;

/**
 * A phone that is allowed to sign payments for one account.
 *
 * The public key is registered while the phone is ONLINE (after the user proves
 * they own the account - here via a one-time enrollment code standing in for the
 * bank's login/OTP). Later, offline, the phone signs payments with the matching
 * private key, which never leaves the device.
 */
@Entity
@Table(name = "devices")
public class Device {

    @Id
    @Column(length = 64)
    private String deviceId;

    @Column(nullable = false)
    private String vpa;

    /** base64 of the X.509 SubjectPublicKeyInfo of an EC P-256 key. */
    @Column(nullable = false, length = 512)
    private String publicKey;

    @Column(nullable = false)
    private boolean revoked;

    @Column(nullable = false)
    private Instant registeredAt;

    public Device() {}

    public Device(String deviceId, String vpa, String publicKey) {
        this.deviceId = deviceId;
        this.vpa = vpa;
        this.publicKey = publicKey;
        this.revoked = false;
        this.registeredAt = Instant.now();
    }

    public String getDeviceId() { return deviceId; }
    public void setDeviceId(String deviceId) { this.deviceId = deviceId; }

    public String getVpa() { return vpa; }
    public void setVpa(String vpa) { this.vpa = vpa; }

    public String getPublicKey() { return publicKey; }
    public void setPublicKey(String publicKey) { this.publicKey = publicKey; }

    public boolean isRevoked() { return revoked; }
    public void setRevoked(boolean revoked) { this.revoked = revoked; }

    public Instant getRegisteredAt() { return registeredAt; }
    public void setRegisteredAt(Instant registeredAt) { this.registeredAt = registeredAt; }
}
