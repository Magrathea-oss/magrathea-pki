package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.signing.SigningAuditEventId;
import com.magrathea.trustengine.kms.signing.SigningAuditEventPhase;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningOperationState;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import com.magrathea.trustengine.kms.signing.SigningSuccessResult;
import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Coordinates one successful audited {@code signContent} operation in the strict ADR-0011 order.
 *
 * <p>The use case validates, authorizes, establishes EC-P256/SIGN eligibility, computes the
 * externally keyed versioned request fingerprint, reserves the encrypted journal, commits intent,
 * invokes the provider once, commits the exact result, commits terminal audit evidence, and only
 * then releases the signature.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-002; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class AuditedSignContentUseCase {
    private static final byte[] REQUEST_FINGERPRINT_DOMAIN =
            "MAG_AUDITED_SIGN_CONTENT_REQUEST_V1".getBytes(StandardCharsets.US_ASCII);

    private final AuditedSigningAuthorizationPort authorization;
    private final RecoverableKeyCustodyPort custody;
    private final SigningResultJournalKeyProvider journalKeyProvider;
    private final SigningResultJournal journal;
    private final SigningAuditPort audit;
    private final ContentSigningProviderPort signingProvider;
    private final Clock clock;

    public AuditedSignContentUseCase(
            AuditedSigningAuthorizationPort authorization,
            RecoverableKeyCustodyPort custody,
            SigningResultJournalKeyProvider journalKeyProvider,
            SigningResultJournal journal,
            SigningAuditPort audit,
            ContentSigningProviderPort signingProvider,
            Clock clock) {
        this.authorization = Objects.requireNonNull(authorization, "authorization");
        this.custody = Objects.requireNonNull(custody, "custody");
        this.journalKeyProvider = Objects.requireNonNull(journalKeyProvider, "journalKeyProvider");
        this.journal = Objects.requireNonNull(journal, "journal");
        this.audit = Objects.requireNonNull(audit, "audit");
        this.signingProvider = Objects.requireNonNull(signingProvider, "signingProvider");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public byte[] signContent(
            String authenticatedCallerIdentity,
            SigningOperationId operationId,
            KeyHandle keyHandle,
            ContentSigningAlgorithm algorithm,
            byte[] content) {
        String caller = requireCaller(authenticatedCallerIdentity);
        Objects.requireNonNull(operationId, "operationId");
        Objects.requireNonNull(keyHandle, "keyHandle");
        if (Objects.requireNonNull(algorithm, "algorithm")
                != ContentSigningAlgorithm.SHA_256_WITH_ECDSA) {
            throw new IllegalArgumentException("Audited content-signing algorithm is unsupported");
        }
        byte[] exactContent = Objects.requireNonNull(content, "content").clone();

        authorization.authorize(caller, keyHandle);
        KeyMetadata metadata = custody.recoverCommitted(keyHandle).metadata();
        requireEligible(keyHandle, metadata);

        SigningRequestBinding binding = new SigningRequestBinding(
                operationId,
                caller,
                keyHandle,
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                fingerprint(operationId, caller, keyHandle, exactContent));
        String reservationCommitment = journal.reserveAudited(binding);
        SigningOperationState state = SigningOperationState.reserved(binding);

        Instant intentTime = clock.instant();
        String intentCommitment = audit.recordIntentOnce(new SigningIntentAuditEvent(
                new SigningAuditEventId(operationId, SigningAuditEventPhase.INTENT),
                caller,
                keyHandle,
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                binding.fingerprint(),
                intentTime,
                reservationCommitment));
        state = state.commitIntent();

        SigningSuccessResult exactResult = new SigningSuccessResult(signingProvider.signContent(
                keyHandle, ContentSigningAlgorithm.SHA_256_WITH_ECDSA, exactContent));
        String resultCommitment = journal.commitAudited(binding, exactResult, intentCommitment);
        state = state.commitTerminalResult(exactResult);

        Instant completionTime = clock.instant();
        audit.recordSuccessOnce(new SigningSuccessAuditEvent(
                new SigningAuditEventId(operationId, SigningAuditEventPhase.TERMINAL),
                caller,
                keyHandle,
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                binding.fingerprint(),
                completionTime,
                SigningTerminalOutcome.SUCCESS,
                resultCommitment));
        state = state.commitTerminalAudit();
        if (!state.releaseEligible()) {
            throw new IllegalStateException("Audited signing result is not release eligible");
        }
        return exactResult.derSignature();
    }

    private SigningRequestFingerprint fingerprint(
            SigningOperationId operationId,
            String caller,
            KeyHandle keyHandle,
            byte[] content) {
        SigningResultJournalKeys keys = journalKeyProvider.currentKeys();
        if (keys == null) {
            throw new IllegalStateException("External signing-result journal keys are unavailable");
        }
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
            return new SigningRequestFingerprint(mac.doFinal(canonicalBytes.toByteArray()));
        } catch (GeneralSecurityException | IOException failure) {
            throw new IllegalStateException("Cannot compute audited signing request fingerprint", failure);
        }
    }

    private static String requireCaller(String caller) {
        if (caller == null || caller.isBlank()) {
            throw new IllegalArgumentException("Authenticated caller identity is required");
        }
        return caller;
    }

    private static void requireEligible(KeyHandle keyHandle, KeyMetadata metadata) {
        if (!metadata.state().permitsCryptographicUse()) {
            throw new KeyNotUsableException(keyHandle, metadata.state());
        }
        if (metadata.algorithm() != KmsKeyAlgorithm.EC_P256 || !metadata.permitsContentSigning()) {
            throw new KeyUsageDeniedException(keyHandle, KmsKeyUsage.SIGN);
        }
    }

    private static void writeCanonical(DataOutputStream output, byte[] value) throws IOException {
        output.writeInt(value.length);
        output.write(value);
    }
}
