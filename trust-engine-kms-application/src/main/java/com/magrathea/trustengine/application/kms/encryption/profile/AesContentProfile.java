package com.magrathea.trustengine.application.kms.encryption.profile;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import java.util.Objects;
import java.util.Set;

/** Immutable deployment document selected for a managed AES key. */
public record AesContentProfile(String revision, KmsEncryptionScheme scheme, Set<Operation> operations) {
    public AesContentProfile {
        if (revision == null || !revision.matches("sha256:[0-9a-f]{64}")) {
            throw new AesProfileException(AesProfileException.Reason.INVALID_DOCUMENT);
        }
        Objects.requireNonNull(scheme, "scheme");
        operations = Set.copyOf(operations);
        if (operations.isEmpty()) throw new AesProfileException(AesProfileException.Reason.INVALID_DOCUMENT);
    }

    public enum Operation {
        ENCRYPT,
        DECRYPT
    }
}
