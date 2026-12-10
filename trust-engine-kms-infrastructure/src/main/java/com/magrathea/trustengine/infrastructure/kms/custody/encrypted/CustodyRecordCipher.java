package com.magrathea.trustengine.infrastructure.kms.custody.encrypted;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;

/** AEAD with a fresh HKDF salt and GCM nonce per write, including writes after backup restoration. */
final class CustodyRecordCipher implements AutoCloseable {
    private final byte[] wrappingKey;
    private final byte[] purpose;
    private final SecureRandom random = new SecureRandom();
    private boolean closed;

    CustodyRecordCipher(byte[] wrappingKey, String profileRevision) {
        this.wrappingKey = wrappingKey;
        purpose = ("magrathea/kms/encrypted-custody/v1/" + profileRevision).getBytes(StandardCharsets.US_ASCII);
    }

    synchronized Envelope seal(String identity, byte[] plaintext) throws GeneralSecurityException {
        var salt = new byte[32];
        var nonce = new byte[12];
        random.nextBytes(salt);
        random.nextBytes(nonce);
        return new Envelope(salt, nonce, cipher(Cipher.ENCRYPT_MODE, identity, salt, nonce).doFinal(plaintext));
    }

    synchronized byte[] open(String identity, Envelope envelope) throws GeneralSecurityException {
        return cipher(Cipher.DECRYPT_MODE, identity, envelope.salt(), envelope.nonce()).doFinal(envelope.ciphertext());
    }

    private Cipher cipher(int operation, String identity, byte[] salt, byte[] nonce) throws GeneralSecurityException {
        if (closed) throw new GeneralSecurityException("Custody cipher is closed");
        var hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(wrappingKey, salt, purpose));
        var key = new byte[32];
        try {
            hkdf.generateBytes(key, 0, key.length);
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(operation, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            cipher.updateAAD(identity.getBytes(StandardCharsets.UTF_8));
            return cipher;
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    synchronized boolean matches(byte[] candidate) {
        return !closed && java.security.MessageDigest.isEqual(wrappingKey, candidate);
    }

    @Override public synchronized void close() {
        Arrays.fill(wrappingKey, (byte) 0);
        closed = true;
    }

    record Envelope(byte[] salt, byte[] nonce, byte[] ciphertext) {}
}
