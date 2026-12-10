package com.magrathea.trustengine.x509.deployment.policy;

import java.util.List;

public record DeploymentPolicySnapshot(
        DeploymentPolicySchemaVersion schemaVersion,
        DeploymentPolicyId policyId,
        ValidatorCatalogVersion catalogVersion,
        ValidatorCatalog validatorCatalog,
        List<PolicyRule> rules) {

    public DeploymentPolicySnapshot {
        if (schemaVersion == null || policyId == null
                || catalogVersion == null || validatorCatalog == null
                || rules == null || rules.isEmpty()) {
            throw new IllegalArgumentException(
                "DeploymentPolicySnapshot requires all fields to be non-null and at least one rule");
        }
        rules = List.copyOf(rules);
    }
}
