package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.encryption.InvalidMagraeadEnvelopeException;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.encryption.MagraeadEnvelope;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import java.util.Arrays;
import java.util.Objects;

/**
 * Authenticates one complete canonical MAGRAEAD envelope and releases only complete plaintext.
 *
 * <p>The immutable request owns a defensive envelope copy. One authoritative lifecycle lease spans
 * committed custody recovery, ordered DECRYPT admission, strict parsing, provider authentication,
 * durable terminal audit, response-release authorization, and construction of the returned
 * plaintext. Neither MAGNONCE nor any mutable request-global context participates.</p>
 *
 * <p>Traceability: UC-KMS-DECRYPT-CONTENT, REQ-KMS-ENCRYPTION-002/004; {@code
 * features/kms/key-encryption.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class DecryptContentUseCase {
    private final PolicyEnforcedAesOperationAdmissionUseCase admission;
    private final AesGcmDecryptionPort decryption;
    private final DecryptionTerminalAuditPort terminalAudit;
    private final DecryptionResponseReleasePort responseRelease;

    public DecryptContentUseCase(
            PolicyEnforcedAesOperationAdmissionUseCase admission,
            AesGcmDecryptionPort decryption,
            DecryptionTerminalAuditPort terminalAudit,
            DecryptionResponseReleasePort responseRelease) {
        this.admission = Objects.requireNonNull(admission, "admission");
        this.decryption = Objects.requireNonNull(decryption, "decryption");
        this.terminalAudit = Objects.requireNonNull(terminalAudit, "terminalAudit");
        this.responseRelease = Objects.requireNonNull(responseRelease, "responseRelease");
    }

    public byte[] execute(Request request) {
        Request exactRequest = Objects.requireNonNull(request, "request");
        byte[] encodedEnvelope = exactRequest.envelope();
        try {
            return admission.executeAdmittedDecrypt(
                    exactRequest.callerIdentity(),
                    exactRequest.policyEvaluationId(),
                    exactRequest.keyHandle(),
                    exactRequest.encryptionScheme(),
                    (keyHandle, encryptionScheme, recoveredKey) -> decryptAdmitted(
                            exactRequest.callerIdentity(),
                            keyHandle,
                            encryptionScheme,
                            encodedEnvelope));
        } finally {
            Arrays.fill(encodedEnvelope, (byte) 0);
        }
    }

    private byte[] decryptAdmitted(
            String callerIdentity,
            KeyHandle requestedKeyHandle,
            KmsEncryptionScheme encryptionScheme,
            byte[] encodedEnvelope) {
        MagraeadEnvelope envelope = parseExact(encodedEnvelope, requestedKeyHandle);
        byte[] nonce = envelope.nonce();
        byte[] aad = envelope.canonicalAad();
        byte[] ciphertext = envelope.ciphertext();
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

    private static MagraeadEnvelope parseExact(byte[] encodedEnvelope, KeyHandle requestedKeyHandle) {
        try {
            MagraeadEnvelope parsed = MagraeadEnvelope.parse(encodedEnvelope);
            if (!requestedKeyHandle.equals(parsed.keyHandle())) {
                throw new DecryptionFailedException();
            }
            return parsed;
        } catch (InvalidMagraeadEnvelopeException failure) {
            throw new DecryptionFailedException();
        }
    }

    /** Immutable request with exact identities and defensive ownership of the complete envelope. */
    public record Request(
            String callerIdentity,
            PolicyEvaluationId policyEvaluationId,
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme,
            byte[] envelope) {
        public Request {
            Objects.requireNonNull(callerIdentity, "callerIdentity");
            Objects.requireNonNull(policyEvaluationId, "policyEvaluationId");
            Objects.requireNonNull(keyHandle, "keyHandle");
            Objects.requireNonNull(encryptionScheme, "encryptionScheme");
            envelope = Objects.requireNonNull(envelope, "envelope").clone();
        }

        @Override
        public byte[] envelope() {
            return envelope.clone();
        }
    }
}
