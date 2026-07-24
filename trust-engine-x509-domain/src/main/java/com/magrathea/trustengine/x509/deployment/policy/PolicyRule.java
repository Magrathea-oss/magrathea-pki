package com.magrathea.trustengine.x509.deployment.policy;

public record PolicyRule(String action, ValidatorId validatorId) {

    public PolicyRule {
        if (action == null || validatorId == null) {
            throw new IllegalArgumentException(
                "PolicyRule requires a non-null action and a non-null validatorId");
        }
    }
}
