package com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.key.KeyHandle;

import java.util.Arrays;

public record AuditEnvelope(KeyHandle keyHandle, byte[] nonce, byte[] ciphertext, byte[] tag) {

    public AuditEnvelope {
        if (keyHandle == null
                || nonce == null || nonce.length != 12
                || ciphertext == null || ciphertext.length > 1_048_576
                || tag == null || tag.length != 16) {
            throw new InvalidMagraeadEnvelopeException();
        }
        nonce = nonce.clone();
        ciphertext = ciphertext.clone();
        tag = tag.clone();
    }

    @Override
    public byte[] nonce() {
        return nonce.clone();
    }

    @Override
    public byte[] ciphertext() {
        return ciphertext.clone();
    }

    @Override
    public byte[] tag() {
        return tag.clone();
    }

    @Override
    public boolean equals(Object candidate) {
        return this == candidate
                || candidate instanceof AuditEnvelope other
                && keyHandle.equals(other.keyHandle)
                && Arrays.equals(nonce, other.nonce)
                && Arrays.equals(ciphertext, other.ciphertext)
                && Arrays.equals(tag, other.tag);
    }

    @Override
    public int hashCode() {
        int result = keyHandle.hashCode();
        result = 31 * result + Arrays.hashCode(nonce);
        result = 31 * result + Arrays.hashCode(ciphertext);
        return 31 * result + Arrays.hashCode(tag);
    }
}
