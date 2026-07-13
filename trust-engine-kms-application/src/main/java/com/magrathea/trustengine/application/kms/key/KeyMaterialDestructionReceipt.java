package com.magrathea.trustengine.application.kms.key;

import java.util.Objects;

/** Non-secret, provider-bounded evidence of logical key-material unavailability. */
public record KeyMaterialDestructionReceipt(String providerIdentity, String assuranceScope) {
    public KeyMaterialDestructionReceipt {
        Objects.requireNonNull(providerIdentity, "providerIdentity");
        Objects.requireNonNull(assuranceScope, "assuranceScope");
    }
}
