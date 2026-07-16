package com.magrathea.trustengine.kms.policy;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public record PolicyDecision(
        PolicyDecisionEffect effect,
        List<PolicyRuleId> denyingRuleIds) {
    private static final int MAXIMUM_DENYING_RULE_ID_COUNT = 64;

    public PolicyDecision {
        if (effect == null || denyingRuleIds == null
                || denyingRuleIds.size() > MAXIMUM_DENYING_RULE_ID_COUNT) {
            throw new InvalidPolicyDecisionException();
        }

        List<PolicyRuleId> canonicalIds = new ArrayList<>(denyingRuleIds.size());
        Set<PolicyRuleId> uniqueIds = new HashSet<>(denyingRuleIds.size());
        for (PolicyRuleId denyingRuleId : denyingRuleIds) {
            if (denyingRuleId == null || !uniqueIds.add(denyingRuleId)) {
                throw new InvalidPolicyDecisionException();
            }
            canonicalIds.add(denyingRuleId);
        }
        if (effect == PolicyDecisionEffect.ALLOW && !canonicalIds.isEmpty()) {
            throw new InvalidPolicyDecisionException();
        }

        canonicalIds.sort((left, right) -> left.token().compareTo(right.token()));
        denyingRuleIds = List.copyOf(canonicalIds);
    }
}
