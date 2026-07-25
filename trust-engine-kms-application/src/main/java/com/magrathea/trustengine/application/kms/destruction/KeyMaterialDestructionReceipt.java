package com.magrathea.trustengine.application.kms.destruction;

import java.util.Objects;
/** Non-secret, provider-bounded evidence of logical key-material unavailability. */
public record KeyMaterialDestructionReceipt(
        DestructionAssuranceReport destructionAssuranceReport) {
    public KeyMaterialDestructionReceipt {
        Objects.requireNonNull(destructionAssuranceReport, "destructionAssuranceReport");
    }

    public String providerIdentity() {
        return destructionAssuranceReport.providerIdentity();
    }

    public String assuranceScope() {
        return destructionAssuranceReport.assuranceScope();
    }
}
