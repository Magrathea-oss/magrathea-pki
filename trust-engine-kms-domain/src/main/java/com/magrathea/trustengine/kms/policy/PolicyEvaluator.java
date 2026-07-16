package com.magrathea.trustengine.kms.policy;

import java.util.ArrayList;
import java.util.List;

public final class PolicyEvaluator {
    public PolicyDecision evaluate(PolicySnapshot snapshot, PolicyOperation operation) {
        if (snapshot == null || operation == null) {
            throw new InvalidPolicyEvaluationException();
        }

        List<PolicyRuleId> denyingRuleIds = new ArrayList<>();
        boolean allowed = false;
        for (PolicyRule rule : snapshot.rules()) {
            if (rule.operation() != operation) {
                continue;
            }
            if (rule.effect() == PolicyEffect.DENY) {
                denyingRuleIds.add(rule.id());
            } else {
                allowed = true;
            }
        }

        if (!denyingRuleIds.isEmpty()) {
            return new PolicyDecision(PolicyDecisionEffect.DENY, denyingRuleIds);
        }
        if (allowed) {
            return new PolicyDecision(PolicyDecisionEffect.ALLOW, List.of());
        }
        return new PolicyDecision(PolicyDecisionEffect.DENY, List.of());
    }
}
