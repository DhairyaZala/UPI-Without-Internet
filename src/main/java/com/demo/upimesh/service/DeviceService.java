package com.demo.upimesh.service;

import com.demo.upimesh.crypto.DeviceSignatureService;
import com.demo.upimesh.model.Account;
import com.demo.upimesh.model.AccountRepository;
import com.demo.upimesh.model.Device;
import com.demo.upimesh.model.DeviceRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * Online-time enrollment of a phone's signing key.
 *
 * In a real deployment, the user would log in to the bank/PSP (OTP, biometrics, etc.)
 * and the app would register the new device key inside that authenticated session.
 * Here a single-use enrollment code stands in for that step.
 */
@Service
public class DeviceService {

    private final SecureRandom rng = new SecureRandom();

    @Autowired private AccountRepository accounts;
    @Autowired private DeviceRepository devices;
    @Autowired private DeviceSignatureService signatures;

    /** Demo helper: issue a fresh single-use enrollment code for an account. */
    @Transactional
    public String issueEnrollmentCode(String vpa) {
        Account acct = accounts.findById(vpa)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown_account"));
        byte[] raw = new byte[9];
        rng.nextBytes(raw);
        String code = HexFormat.of().formatHex(raw);
        acct.setEnrollmentCode(code);
        accounts.save(acct);
        return code;
    }

    @Transactional
    public Device register(String deviceId, String vpa, String publicKeyBase64, String enrollmentCode) {
        if (deviceId == null || deviceId.isBlank() || deviceId.length() > 64
                || vpa == null || publicKeyBase64 == null || enrollmentCode == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "malformed_request");
        }
        Account acct = accounts.findById(vpa)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.FORBIDDEN, "enrollment_denied"));

        String expected = acct.getEnrollmentCode();
        boolean ok = expected != null && MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8), enrollmentCode.getBytes(StandardCharsets.UTF_8));
        if (!ok) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "enrollment_denied");
        }

        try {
            signatures.parsePublicKey(publicKeyBase64);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid_public_key");
        }

        if (devices.existsById(deviceId)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "device_exists");
        }

        acct.setEnrollmentCode(null); // single use
        accounts.save(acct);
        return devices.save(new Device(deviceId, vpa, publicKeyBase64));
    }
}
