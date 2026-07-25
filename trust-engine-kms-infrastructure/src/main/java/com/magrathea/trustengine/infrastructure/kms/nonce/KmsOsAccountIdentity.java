package com.magrathea.trustengine.infrastructure.kms.nonce;

import java.nio.file.attribute.UserPrincipal;
import java.util.Objects;

/** Exact configured operating-system account that must own the MAGNONCE root and descendants. */
public record KmsOsAccountIdentity(String accountName) {
    public KmsOsAccountIdentity {
        accountName = Objects.requireNonNull(accountName, "accountName");
        if (accountName.isBlank()) {
            throw new IllegalArgumentException("KMS OS account name is required");
        }
    }

    boolean matches(UserPrincipal observedOwner) {
        return accountName.equals(Objects.requireNonNull(observedOwner, "observedOwner").getName());
    }
}
