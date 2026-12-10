package com.magrathea.trustengine.application.kms.signing.profile;

import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import java.util.Objects;
import java.util.Set;

/** An admitted immutable document selecting a full-content signature suite and its allowed operations. */
public record ContentSigningProfile(String revision, ContentSigningAlgorithm algorithm, Set<Operation> operations) {
    public ContentSigningProfile {
        if (revision == null || !revision.matches("sha256:[0-9a-f]{64}")) {
            throw new ContentProfileException(ContentProfileException.Reason.INVALID_DOCUMENT);
        }
        Objects.requireNonNull(algorithm, "algorithm");
        operations = Set.copyOf(operations);
        if (operations.isEmpty()) throw new ContentProfileException(ContentProfileException.Reason.INVALID_DOCUMENT);
    }

    public enum Operation {
        SIGN_CONTENT,
        VERIFY_CONTENT
    }
}
