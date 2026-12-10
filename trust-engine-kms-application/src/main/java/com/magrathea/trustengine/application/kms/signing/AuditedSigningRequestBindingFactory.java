package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import java.util.Objects;

/** Coordinates validated request identity, key selection, and infrastructure fingerprinting. */
final class AuditedSigningRequestBindingFactory {
    private final SigningResultJournalKeyProvider journalKeyProvider;
    private final SigningRequestFingerprintPort fingerprintPort;

    AuditedSigningRequestBindingFactory(
            SigningResultJournalKeyProvider journalKeyProvider,
            SigningRequestFingerprintPort fingerprintPort) {
        this.journalKeyProvider = Objects.requireNonNull(journalKeyProvider, "journalKeyProvider");
        this.fingerprintPort = Objects.requireNonNull(fingerprintPort, "fingerprintPort");
    }

    SigningRequestBinding create(
            String caller, SigningOperationId operationId, KeyHandle keyHandle, byte[] content, String profileRevision) {
        return create(caller, operationId, keyHandle, content, profileRevision, requireCurrentKeys());
    }

    SigningRequestBinding createForRetainedResult(
            String caller, SigningOperationId operationId, KeyHandle keyHandle,
            byte[] content, String profileRevision, String retainedKeyIdentifier) {
        return create(caller, operationId, keyHandle, content, profileRevision,
                requireHistoricalKeys(retainedKeyIdentifier));
    }

    private SigningRequestBinding create(
            String caller, SigningOperationId operationId, KeyHandle keyHandle,
            byte[] content, String profileRevision, SigningResultJournalKeys keys) {
        SigningOperationKind kind = SigningOperationKind.SIGN_CONTENT;
        SigningScheme scheme = SigningScheme.SHA_256_WITH_ECDSA;
        SigningRequestBinding.validateIdentity(operationId, caller, keyHandle, kind, scheme);
        SigningRequestFingerprint fingerprint = profileRevision == null
                ? fingerprintPort.calculate(operationId, caller, keyHandle, KmsKeyAlgorithm.EC_P256,
                        kind, scheme, content, keys.requestBindingKey())
                : fingerprintPort.calculateProfiled(operationId, caller, keyHandle, KmsKeyAlgorithm.EC_P256,
                        kind, scheme, content, keys.requestBindingKey(), profileRevision);
        return new SigningRequestBinding(operationId, caller, keyHandle, kind, scheme, fingerprint);
    }

    private SigningResultJournalKeys requireCurrentKeys() {
        try {
            SigningResultJournalKeys keys = journalKeyProvider.currentKeys();
            if (keys == null) {
                throw new SigningJournalKeyUnavailableException();
            }
            return keys;
        } catch (RuntimeException unavailable) {
            throw new SigningJournalKeyUnavailableException();
        }
    }

    private SigningResultJournalKeys requireHistoricalKeys(String retainedKeyIdentifier) {
        try {
            SigningResultJournalKeys keys =
                    journalKeyProvider.historicalKeysFor(retainedKeyIdentifier);
            if (keys == null || !keys.keyIdentifier().equals(retainedKeyIdentifier)) {
                throw new SigningResultReplayUnavailableException();
            }
            return keys;
        } catch (RuntimeException unavailable) {
            throw new SigningResultReplayUnavailableException();
        }
    }
}
