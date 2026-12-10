package com.magrathea.trustengine.application.kms.encryption;

import com.magrathea.trustengine.application.kms.encryption.envelope.AesGcmEnvelopeCodecPort;
import com.magrathea.trustengine.application.kms.encryption.envelope.AesGcmEnvelopeCodecPort.AuditEnvelope;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import java.util.Arrays;
import java.util.Objects;

import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
/**
 * Encrypts one bounded request into the canonical provider-neutral MAGRAEAD envelope.
 *
 * <p>The request is immutable and request-scoped. The authoritative lifecycle lease is retained
 * through committed custody access, nonce reservation, provider completion, durable terminal
 * audit, and response-release authorization. No successful bytes are returned before those steps
 * complete.</p>
 *
 * <p>Traceability: UC-KMS-ENCRYPT-CONTENT, REQ-KMS-ENCRYPTION-001; {@code
 * features/kms/key-encryption.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class EncryptContentUseCase {
    public static final int MAX_PLAINTEXT_BYTES = 1_048_576;
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BYTES = 16;

    private final PolicyEnforcedAesOperationAdmissionUseCase admission;
    private final NonceAuthorityPort nonceAuthority;
    private final AesGcmEncryptionPort encryption;
    private final EncryptionTerminalAuditPort terminalAudit;
    private final EncryptionResponseReleasePort responseRelease;
    private final AesGcmEnvelopeCodecPort envelopeCodec;

    public EncryptContentUseCase(
            PolicyEnforcedAesOperationAdmissionUseCase admission,
            NonceAuthorityPort nonceAuthority,
            AesGcmEncryptionPort encryption,
            EncryptionTerminalAuditPort terminalAudit,
            EncryptionResponseReleasePort responseRelease,
            AesGcmEnvelopeCodecPort envelopeCodec) {
        this.admission = Objects.requireNonNull(admission, "admission");
        this.nonceAuthority = Objects.requireNonNull(nonceAuthority, "nonceAuthority");
        this.encryption = Objects.requireNonNull(encryption, "encryption");
        this.terminalAudit = Objects.requireNonNull(terminalAudit, "terminalAudit");
        this.responseRelease = Objects.requireNonNull(responseRelease, "responseRelease");
        this.envelopeCodec = Objects.requireNonNull(envelopeCodec, "envelopeCodec");
    }

    public byte[] execute(Request request) {
        Request exactRequest = Objects.requireNonNull(request, "request");
        byte[] plaintext = exactRequest.plaintext();
        if (plaintext.length > MAX_PLAINTEXT_BYTES) {
            throw new EncryptionPlaintextBoundaryException();
        }
        try {
            return admission.executeAdmittedEncrypt(
                    exactRequest.callerIdentity(),
                    exactRequest.policyEvaluationId(),
                    exactRequest.keyHandle(),
                    exactRequest.encryptionScheme(),
                    (keyHandle, encryptionScheme, recoveredKey) -> encryptAdmitted(
                            exactRequest.callerIdentity(),
                            keyHandle,
                            encryptionScheme,
                            recoveredKey,
                            plaintext));
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    private byte[] encryptAdmitted(
            String callerIdentity,
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme,
            RecoveredCustodiedKey recoveredKey,
            byte[] plaintext) {
        RecoveredSecretCustodyContext custodyContext = recoveredKey.secretCustodyContext()
                .orElseThrow(EncryptionProviderFailureException::new);
        NonceAuthorityPort.Reservation reservation =
                nonceAuthority.reserve(keyHandle, custodyContext);
        byte[] nonce = reservation.nonce();
        if (nonce.length != NONCE_BYTES) {
            throw new EncryptionProviderFailureException();
        }
        byte[] aad = envelopeCodec.canonicalAad(keyHandle, plaintext.length);
        try {
            AesGcmEncryptionResult encrypted = Objects.requireNonNull(
                    encryption.encrypt(keyHandle, encryptionScheme, nonce, aad, plaintext),
                    "encryptionResult");
            byte[] ciphertext = encrypted.ciphertext();
            byte[] tag = encrypted.tag();
            if (ciphertext.length != plaintext.length || tag.length != TAG_BYTES) {
                throw new EncryptionProviderFailureException();
            }
            AuditEnvelope envelope = new AuditEnvelope(keyHandle, nonce, ciphertext, tag);
            try {
                terminalAudit.commitSuccessfulEncrypt(callerIdentity, keyHandle, encryptionScheme);
            } catch (RuntimeException failure) {
                throw new EncryptionAuditCommitFailureException(failure);
            }
            responseRelease.release(keyHandle);
            return envelopeCodec.encode(envelope);
        } finally {
            Arrays.fill(nonce, (byte) 0);
            Arrays.fill(aad, (byte) 0);
        }
    }

    /** Immutable request value with defensive plaintext ownership and no mutable request context. */
    public record Request(
            String callerIdentity,
            PolicyEvaluationId policyEvaluationId,
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme,
            byte[] plaintext) {
        public Request {
            Objects.requireNonNull(callerIdentity, "callerIdentity");
            Objects.requireNonNull(policyEvaluationId, "policyEvaluationId");
            Objects.requireNonNull(keyHandle, "keyHandle");
            Objects.requireNonNull(encryptionScheme, "encryptionScheme");
            plaintext = Objects.requireNonNull(plaintext, "plaintext").clone();
        }

        @Override
        public byte[] plaintext() {
            return plaintext.clone();
        }
    }
}
