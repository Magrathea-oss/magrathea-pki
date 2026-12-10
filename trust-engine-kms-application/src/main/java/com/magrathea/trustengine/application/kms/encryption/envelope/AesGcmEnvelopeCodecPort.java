package com.magrathea.trustengine.application.kms.encryption.envelope;

import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Arrays;
import java.util.Objects;

/** Application boundary for the versioned AES-GCM envelope wire format. */
public interface AesGcmEnvelopeCodecPort {
    byte[] encode(AuditEnvelope envelope);

    AuditEnvelope parse(byte[] encoded);

    byte[] canonicalAad(KeyHandle keyHandle, int ciphertextLength);

    /** Parsed application data; format validation and byte encoding belong to the adapter. */
    record AuditEnvelope(KeyHandle keyHandle, byte[] nonce, byte[] ciphertext, byte[] tag) {
        public AuditEnvelope {
            Objects.requireNonNull(keyHandle, "keyHandle");
            nonce = Objects.requireNonNull(nonce, "nonce").clone();
            ciphertext = Objects.requireNonNull(ciphertext, "ciphertext").clone();
            tag = Objects.requireNonNull(tag, "tag").clone();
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
}
