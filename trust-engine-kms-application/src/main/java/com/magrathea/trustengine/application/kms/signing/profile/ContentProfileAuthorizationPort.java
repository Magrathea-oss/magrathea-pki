package com.magrathea.trustengine.application.kms.signing.profile;

import com.magrathea.trustengine.application.kms.signing.profile.ContentSigningProfile.Operation;
import com.magrathea.trustengine.kms.key.KeyHandle;

/** Deployment policy admission of a caller, key, operation and exact selected profile. */
@FunctionalInterface
public interface ContentProfileAuthorizationPort {
    boolean permits(String caller, KeyHandle keyHandle, Operation operation, ContentSigningProfile profile);
}
