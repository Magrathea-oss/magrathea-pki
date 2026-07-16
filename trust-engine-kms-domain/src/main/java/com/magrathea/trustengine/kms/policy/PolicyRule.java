package com.magrathea.trustengine.kms.policy;

public record PolicyRule(PolicyRuleId id, PolicyEffect effect, PolicyOperation operation) {
    public PolicyRule {
        if (id == null || effect == null || operation == null) {
            throw new InvalidPolicyRuleException();
        }
    }
}
