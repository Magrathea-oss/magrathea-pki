package com.magrathea.trustengine.application.kms.signing.profile;

import com.magrathea.trustengine.application.kms.signing.ContentVerificationResult;
import com.magrathea.trustengine.application.kms.signing.SignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.VerifyContentUseCase;
import com.magrathea.trustengine.application.kms.signing.profile.ContentSigningProfile.Operation;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Objects;

/** Applies the selected profile to managed content operations (REQ-PLATFORM-CRYPTO-PROFILE-001, ARC42 A.9). */
public final class ProfiledContentUseCase {
    private final SelectContentSigningProfileUseCase profiles;
    private final SignContentUseCase signer;
    private final VerifyContentUseCase verifier;

    public ProfiledContentUseCase(ContentSigningProfiles profiles, ContentProfileAuthorizationPort authorization,
            SignContentUseCase signer, VerifyContentUseCase verifier) {
        this.profiles = new SelectContentSigningProfileUseCase(profiles, authorization);
        this.signer = Objects.requireNonNull(signer);
        this.verifier = Objects.requireNonNull(verifier);
    }

    public SignedContent sign(String caller, KeyHandle key, String revision, byte[] content) {
        var profile = profiles.select(caller, key, revision, Operation.SIGN_CONTENT);
        return new SignedContent(signer.signContent(key, profile.algorithm(), content), profile.revision());
    }

    public VerifiedContent verify(String caller, KeyHandle key, String revision, byte[] content, byte[] signature) {
        var profile = profiles.select(caller, key, revision, Operation.VERIFY_CONTENT);
        return new VerifiedContent(verifier.verifyContent(key, profile.algorithm(), content, signature), profile.revision());
    }

    public record VerifiedContent(ContentVerificationResult result, String profileRevision) { }
}
