package com.magrathea.trustengine.application.kms.signing.profile.audited;

import com.magrathea.trustengine.application.kms.signing.PolicyEnforcedAuditedSignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.RecoverAuditedSigningUseCase;
import com.magrathea.trustengine.application.kms.signing.profile.ContentSigningProfile.Operation;
import com.magrathea.trustengine.application.kms.signing.profile.SelectContentSigningProfileUseCase;
import com.magrathea.trustengine.application.kms.signing.profile.SignedContent;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import java.util.Objects;
import java.util.Optional;

/** Managed audited signing and recovery bound to the exact authorized profile revision. */
public final class ProfiledAuditedContentUseCase {
    private final SelectContentSigningProfileUseCase profiles;
    private final PolicyEnforcedAuditedSignContentUseCase signing;
    private final RecoverAuditedSigningUseCase recovery;

    public ProfiledAuditedContentUseCase(SelectContentSigningProfileUseCase profiles,
            PolicyEnforcedAuditedSignContentUseCase signing, RecoverAuditedSigningUseCase recovery) {
        this.profiles = Objects.requireNonNull(profiles, "profiles");
        this.signing = Objects.requireNonNull(signing, "signing");
        this.recovery = Objects.requireNonNull(recovery, "recovery");
    }

    public SignedContent sign(String caller, PolicyEvaluationId evaluationId, SigningOperationId operationId,
            KeyHandle key, String expectedRevision, byte[] content) {
        var profile = profiles.select(caller, key, expectedRevision, Operation.SIGN_CONTENT);
        var signature = signing.signProfiled(caller, evaluationId, operationId, key, profile, content);
        return new SignedContent(signature, profile.revision());
    }

    public Optional<RecoveryReceipt> recover(String caller, SigningOperationId operationId, KeyHandle key,
            String expectedRevision, byte[] content) {
        var profile = profiles.select(caller, key, expectedRevision, Operation.SIGN_CONTENT);
        return recovery.recoverProfiled(caller, operationId, key, profile, content)
                .map(result -> new RecoveryReceipt(result, profile.revision()));
    }

    public record RecoveryReceipt(SigningTerminalResult terminalResult, String profileRevision) {
    }
}
