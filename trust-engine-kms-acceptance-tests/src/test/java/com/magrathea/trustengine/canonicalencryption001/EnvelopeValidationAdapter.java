package com.magrathea.trustengine.canonicalencryption001;

import com.magrathea.trustengine.application.kms.encryption.envelope.AesGcmEnvelopeCodecPort.AuditEnvelope;
import com.magrathea.trustengine.infrastructure.kms.encryption.AuditEnvelopeCodecAdapter;
import com.magrathea.trustengine.infrastructure.kms.encryption.RestrictedLocalJcaAesGcmDecryptionAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;

/** Acceptance bridge that delegates MAGRAEAD framing and authentication to infrastructure. */
final class EnvelopeValidationAdapter {
    private EnvelopeValidationAdapter() {
    }

    static AuditEnvelope parse(byte[] encoded) {
        return new AuditEnvelopeCodecAdapter().parse(encoded);
    }

    static byte[] encode(AuditEnvelope envelope) {
        return new AuditEnvelopeCodecAdapter().encode(envelope);
    }

    static byte[] canonicalAad(KeyHandle keyHandle, int ciphertextLength) {
        return new AuditEnvelopeCodecAdapter().canonicalAad(keyHandle, ciphertextLength);
    }

    static byte[] authenticate(
            PlainFileKeyStoreAdapter custody,
            AuditEnvelope envelope,
            byte[] canonicalAad) {
        return new RestrictedLocalJcaAesGcmDecryptionAdapter(custody).decrypt(
                envelope.keyHandle(),
                KmsEncryptionScheme.AES_256_GCM,
                envelope.nonce(),
                canonicalAad,
                envelope.ciphertext(),
                envelope.tag());
    }
}
