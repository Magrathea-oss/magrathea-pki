package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
/** Creates the one externally keyed canonical request binding used by admission and recovery. */
final class AuditedSigningRequestBindingFactory {
    private static final byte[] REQUEST_FINGERPRINT_DOMAIN =
            "MAG_AUDITED_SIGN_CONTENT_REQUEST_V1".getBytes(StandardCharsets.US_ASCII);

    private final SigningResultJournalKeyProvider journalKeyProvider;

    AuditedSigningRequestBindingFactory(SigningResultJournalKeyProvider journalKeyProvider) {
        this.journalKeyProvider = Objects.requireNonNull(journalKeyProvider, "journalKeyProvider");
    }

    SigningRequestBinding create(
            String caller,
            SigningOperationId operationId,
            KeyHandle keyHandle,
            byte[] content) {
        return create(caller, operationId, keyHandle, content, requireCurrentKeys());
    }

    SigningRequestBinding createForRetainedResult(
            String caller,
            SigningOperationId operationId,
            KeyHandle keyHandle,
            byte[] content,
            String retainedKeyIdentifier) {
        return create(
                caller,
                operationId,
                keyHandle,
                content,
                requireHistoricalKeys(retainedKeyIdentifier));
    }

    private SigningRequestBinding create(
            String caller,
            SigningOperationId operationId,
            KeyHandle keyHandle,
            byte[] content,
            SigningResultJournalKeys keys) {
        try {
            ByteArrayOutputStream canonicalBytes = new ByteArrayOutputStream();
            try (DataOutputStream canonical = new DataOutputStream(canonicalBytes)) {
                writeCanonical(canonical, REQUEST_FINGERPRINT_DOMAIN);
                writeCanonical(canonical, operationId.token().getBytes(StandardCharsets.US_ASCII));
                writeCanonical(canonical, caller.getBytes(StandardCharsets.UTF_8));
                writeCanonical(canonical, keyHandle.token().getBytes(StandardCharsets.UTF_8));
                writeCanonical(canonical, KmsKeyAlgorithm.EC_P256.wireToken()
                        .getBytes(StandardCharsets.US_ASCII));
                writeCanonical(canonical, SigningOperationKind.SIGN_CONTENT.wireToken()
                        .getBytes(StandardCharsets.US_ASCII));
                writeCanonical(canonical, SigningScheme.SHA_256_WITH_ECDSA.wireToken()
                        .getBytes(StandardCharsets.US_ASCII));
                writeCanonical(canonical, content);
            }
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(keys.requestBindingKey(), "HmacSHA256"));
            return new SigningRequestBinding(
                    operationId,
                    caller,
                    keyHandle,
                    SigningOperationKind.SIGN_CONTENT,
                    SigningScheme.SHA_256_WITH_ECDSA,
                    new SigningRequestFingerprint(mac.doFinal(canonicalBytes.toByteArray())));
        } catch (GeneralSecurityException | IOException failure) {
            throw new IllegalStateException("Cannot compute audited signing request fingerprint", failure);
        }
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

    private static void writeCanonical(DataOutputStream output, byte[] value) throws IOException {
        output.writeInt(value.length);
        output.write(value);
    }
}
