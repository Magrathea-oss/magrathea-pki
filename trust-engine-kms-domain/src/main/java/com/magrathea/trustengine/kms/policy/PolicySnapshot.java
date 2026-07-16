package com.magrathea.trustengine.kms.policy;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public record PolicySnapshot(PolicyId policyId, PolicyVersion version, List<PolicyRule> rules) {
    private static final int MINIMUM_RULE_COUNT = 1;
    private static final int MAXIMUM_RULE_COUNT = 64;

    public PolicySnapshot {
        if (policyId == null || version == null || rules == null
                || rules.size() < MINIMUM_RULE_COUNT || rules.size() > MAXIMUM_RULE_COUNT) {
            throw new InvalidPolicySnapshotException();
        }

        List<PolicyRule> canonicalRules = new ArrayList<>(rules.size());
        Set<PolicyRuleId> ruleIds = new HashSet<>(rules.size());
        for (PolicyRule rule : rules) {
            if (rule == null || !ruleIds.add(rule.id())) {
                throw new InvalidPolicySnapshotException();
            }
            canonicalRules.add(rule);
        }
        canonicalRules.sort((left, right) -> left.id().token().compareTo(right.id().token()));
        rules = List.copyOf(canonicalRules);
    }
}
