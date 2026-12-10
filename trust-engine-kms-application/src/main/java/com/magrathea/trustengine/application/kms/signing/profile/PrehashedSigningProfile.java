package com.magrathea.trustengine.application.kms.signing.profile;

import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.PrehashedDigestAlgorithm;

/** Immutable deployment document specifying a signature suite and external digest algorithm. */
public record PrehashedSigningProfile(String revision, ContentSigningAlgorithm signatureAlgorithm,
        PrehashedDigestAlgorithm digestAlgorithm) {
    public PrehashedSigningProfile {
        if (revision == null || !revision.matches("sha256:[0-9a-f]{64}")
                || signatureAlgorithm != ContentSigningAlgorithm.SHA_256_WITH_ECDSA
                || digestAlgorithm != PrehashedDigestAlgorithm.SHA_256) {
            throw new ContentProfileException(ContentProfileException.Reason.INVALID_DOCUMENT);
        }
    }
}
