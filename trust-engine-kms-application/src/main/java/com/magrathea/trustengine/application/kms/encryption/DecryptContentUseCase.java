package com.magrathea.trustengine.application.kms.encryption;

import com.magrathea.trustengine.application.kms.encryption.envelope.AesGcmEnvelopeCodecPort;
import com.magrathea.trustengine.application.kms.encryption.envelope.AesGcmEnvelopeCodecPort.AuditEnvelope;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import java.util.Arrays;
import java.util.Objects;
/**
 * Authenticates one complete canonical MAGRAEAD envelope and releases only complete plaintext.
 *
 * <p>The immutable request owns a defensive copy only for bounded envelope input; oversized input
 * is represented without copying or retention. One authoritative lifecycle lease spans committed
 * custody recovery, ordered DECRYPT admission, strict parsing, provider authentication,
 * durable terminal audit, response-release authorization, and construction of the returned
 * plaintext. Neither Nonce Authority v1 nor any mutable request-global context participates.</p>
 *
 * <p>Traceability: UC-KMS-DECRYPT-CONTENT, REQ-KMS-ENCRYPTION-002/004; {@code
 * features/kms/key-encryption.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class DecryptContentUseCase {
    private final PolicyEnforcedAesOperationAdmissionUseCase admission;
    private final AesGcmDecryptionPort decryption;
    private final DecryptionTerminalAuditPort terminalAudit;
    private final DecryptionResponseReleasePort responseRelease;
    private final AesGcmEnvelopeCodecPort envelopeCodec;

    public DecryptContentUseCase(
            PolicyEnforcedAesOperationAdmissionUseCase admission,
            AesGcmDecryptionPort decryption,
            DecryptionTerminalAuditPort terminalAudit,
            DecryptionResponseReleasePort responseRelease,
            AesGcmEnvelopeCodecPort envelopeCodec) {
        this.admission = Objects.requireNonNull(admission, "admission");
        this.decryption = Objects.requireNonNull(decryption, "decryption");
        this.terminalAudit = Objects.requireNonNull(terminalAudit, "terminalAudit");
        this.responseRelease = Objects.requireNonNull(responseRelease, "responseRelease");
        this.envelopeCodec = Objects.requireNonNull(envelopeCodec, "envelopeCodec");
    }

    public byte[] execute(Request request) {
        Request exactRequest = Objects.requireNonNull(request, "request");
        return admission.executeAdmittedDecrypt(
                exactRequest.callerIdentity(),
                exactRequest.policyEvaluationId(),
                exactRequest.keyHandle(),
                exactRequest.encryptionScheme(),
                (keyHandle, encryptionScheme, recoveredKey) -> {
                    if (exactRequest.rejectedEnvelope()) {
                        throw new DecryptionFailedException();
                    }
                    return decryptAdmitted(
                            exactRequest.callerIdentity(),
                            keyHandle,
                            encryptionScheme,
                            exactRequest.capturedEnvelope());
                });
    }

    private byte[] decryptAdmitted(
            String callerIdentity,
            KeyHandle requestedKeyHandle,
            KmsEncryptionScheme encryptionScheme,
            byte[] encodedEnvelope) {
        AuditEnvelope envelope = parseExact(encodedEnvelope, requestedKeyHandle);
        byte[] nonce = envelope.nonce();
        byte[] ciphertext = envelope.ciphertext();
        byte[] aad = envelopeCodec.canonicalAad(requestedKeyHandle, ciphertext.length);
        byte[] tag = envelope.tag();
        byte[] plaintext = null;
        try {
            try {
                plaintext = decryption.decrypt(
                        requestedKeyHandle,
                        encryptionScheme,
                        nonce,
                        aad,
                        ciphertext,
                        tag);
            } catch (DecryptionFailedException failure) {
                throw failure;
            } catch (RuntimeException failure) {
                throw new DecryptionFailedException();
            }
            if (plaintext == null || plaintext.length != ciphertext.length) {
                throw new DecryptionFailedException();
            }
            try {
                terminalAudit.commitSuccessfulDecrypt(
                        callerIdentity, requestedKeyHandle, encryptionScheme);
            } catch (RuntimeException failure) {
                throw new DecryptionAuditCommitFailureException();
            }
            try {
                responseRelease.authorizeRelease(requestedKeyHandle);
            } catch (RuntimeException failure) {
                throw new DecryptionFailedException();
            }
            return plaintext.clone();
        } finally {
            Arrays.fill(nonce, (byte) 0);
            Arrays.fill(aad, (byte) 0);
            Arrays.fill(ciphertext, (byte) 0);
            Arrays.fill(tag, (byte) 0);
            if (plaintext != null) {
                Arrays.fill(plaintext, (byte) 0);
            }
        }
    }

    private AuditEnvelope parseExact(byte[] encodedEnvelope, KeyHandle requestedKeyHandle) {
        try {
            AuditEnvelope parsed = envelopeCodec.parse(encodedEnvelope);
            if (!requestedKeyHandle.equals(parsed.keyHandle())) {
                throw new DecryptionFailedException();
            }
            return parsed;
        } catch (DecryptionFailedException failure) {
            throw failure;
        } catch (RuntimeException failure) {
            throw new DecryptionFailedException();
        }
    }

    /** Immutable request with exact identities and bounded defensive envelope capture. */
    public record Request(
            String callerIdentity,
            PolicyEvaluationId policyEvaluationId,
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme,
            byte[] envelope) {
        private static final int MAX_ENVELOPE_LENGTH = 1_048_877;
        private static final byte[] REJECTED_ENVELOPE = new byte[0];

        public Request {
            Objects.requireNonNull(callerIdentity, "callerIdentity");
            Objects.requireNonNull(policyEvaluationId, "policyEvaluationId");
            Objects.requireNonNull(keyHandle, "keyHandle");
            Objects.requireNonNull(encryptionScheme, "encryptionScheme");
            byte[] submittedEnvelope = Objects.requireNonNull(envelope, "envelope");
            envelope = submittedEnvelope.length > MAX_ENVELOPE_LENGTH
                    ? REJECTED_ENVELOPE
                    : submittedEnvelope.clone();
        }

        @Override
        public byte[] envelope() {
            return envelope.clone();
        }

        private boolean rejectedEnvelope() {
            return envelope == REJECTED_ENVELOPE;
        }

        private byte[] capturedEnvelope() {
            return envelope;
        }
    }
}
