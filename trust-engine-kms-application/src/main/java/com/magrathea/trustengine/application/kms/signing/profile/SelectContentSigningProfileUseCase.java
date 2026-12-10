package com.magrathea.trustengine.application.kms.signing.profile;

import com.magrathea.trustengine.application.kms.signing.profile.ContentProfileException.Reason;
import com.magrathea.trustengine.application.kms.signing.profile.ContentSigningProfile.Operation;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Objects;

/** Selects and authorizes one exact full-content profile for a managed key and operation. */
public final class SelectContentSigningProfileUseCase {
    private final ContentSigningProfiles profiles;
    private final ContentProfileAuthorizationPort authorization;

    public SelectContentSigningProfileUseCase(ContentSigningProfiles profiles, ContentProfileAuthorizationPort authorization) {
        this.profiles = Objects.requireNonNull(profiles, "profiles");
        this.authorization = Objects.requireNonNull(authorization, "authorization");
    }

    public ContentSigningProfile select(String caller, KeyHandle key, String revision, Operation operation) {
        if (caller == null || caller.isBlank()) throw new ContentProfileException(Reason.PROFILE_DENIED);
        var profile = profiles.selectedFor(key).filter(selected -> revision == null || selected.revision().equals(revision))
                .orElseThrow(() -> new ContentProfileException(Reason.PROFILE_UNAVAILABLE));
        if (!authorization.permits(caller, key, operation, profile)) throw new ContentProfileException(Reason.PROFILE_DENIED);
        if (!profile.operations().contains(operation)) throw new ContentProfileException(Reason.OPERATION_NOT_PERMITTED);
        return profile;
    }
}
