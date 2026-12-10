package com.magrathea.trustengine.application.kms.signing.profile;

import com.magrathea.trustengine.application.kms.signing.SignPrehashedUseCase;
import com.magrathea.trustengine.application.kms.signing.profile.ContentProfileException.Reason;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Objects;

/**
 * Resolves the external digest algorithm and signature suite from the selected profile.
 * Traceability: REQ-PLATFORM-CRYPTO-PROFILE-001, features/platform/cryptographic-operation-profiles.feature.
 */
public final class ProfiledPrehashedSigningUseCase {
    private final PrehashedSigningProfiles profiles;
    private final PrehashedProfileAuthorizationPort authorization;
    private final SignPrehashedUseCase signing;

    public ProfiledPrehashedSigningUseCase(PrehashedSigningProfiles profiles,
            PrehashedProfileAuthorizationPort authorization, SignPrehashedUseCase signing) {
        this.profiles = Objects.requireNonNull(profiles, "profiles");
        this.authorization = Objects.requireNonNull(authorization, "authorization");
        this.signing = Objects.requireNonNull(signing, "signing");
    }

    public SignedContent sign(String caller, KeyHandle key, String expectedRevision, byte[] digest) {
        if (caller == null || caller.isBlank()) throw new ContentProfileException(Reason.PROFILE_DENIED);
        var profile = profiles.selectedFor(key)
                .filter(selected -> expectedRevision == null || selected.revision().equals(expectedRevision))
                .orElseThrow(() -> new ContentProfileException(Reason.PROFILE_UNAVAILABLE));
        if (!authorization.permitsSigning(caller, key, profile)) {
            throw new ContentProfileException(Reason.PROFILE_DENIED);
        }
        byte[] signature = signing.signPrehashed(key, profile.signatureAlgorithm(), profile.digestAlgorithm(), digest);
        return new SignedContent(signature, profile.revision());
    }
}
