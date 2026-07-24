package com.magrathea.trustengine.x509.deployment.policy;

import java.util.List;
import java.util.Set;

public record DiffResult(
        boolean schemaVersionChanged,
        boolean policyIdChanged,
        boolean catalogVersionChanged,
        Set<ValidatorId> validatorsAdded,
        Set<ValidatorId> validatorsRemoved,
        List<PolicyRule> rulesAdded,
        List<PolicyRule> rulesRemoved,
        String summary) {

    public DiffResult {
        if (summary == null) throw new IllegalArgumentException("summary must not be null");
    }
}
