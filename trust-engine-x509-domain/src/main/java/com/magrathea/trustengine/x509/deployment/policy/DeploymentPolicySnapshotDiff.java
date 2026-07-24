package com.magrathea.trustengine.x509.deployment.policy;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

public record DeploymentPolicySnapshotDiff(
        DeploymentPolicySnapshot before,
        DeploymentPolicySnapshot after) {

    public DeploymentPolicySnapshotDiff {
        if (before == null || after == null) {
            throw new IllegalArgumentException("before and after must not be null");
        }
    }

    public DiffResult diff() {
        boolean schemaVersionChanged = !before.schemaVersion().equals(after.schemaVersion());
        boolean policyIdChanged = !before.policyId().equals(after.policyId());
        boolean catalogVersionChanged = !before.catalogVersion().equals(after.catalogVersion());

        Set<ValidatorId> beforeValidators = new HashSet<>(before.validatorCatalog().validators());
        Set<ValidatorId> afterValidators = new HashSet<>(after.validatorCatalog().validators());

        Set<ValidatorId> validatorsAdded = new HashSet<>(afterValidators);
        validatorsAdded.removeAll(beforeValidators);

        Set<ValidatorId> validatorsRemoved = new HashSet<>(beforeValidators);
        validatorsRemoved.removeAll(afterValidators);

        List<PolicyRule> beforeRules = before.rules();
        List<PolicyRule> afterRules = after.rules();

        List<PolicyRule> rulesAdded = afterRules.stream()
                .filter(rule -> !beforeRules.contains(rule))
                .collect(Collectors.toList());

        List<PolicyRule> rulesRemoved = beforeRules.stream()
                .filter(rule -> !afterRules.contains(rule))
                .collect(Collectors.toList());

        String summary;
        if (!schemaVersionChanged && !policyIdChanged && !catalogVersionChanged
                && validatorsAdded.isEmpty() && validatorsRemoved.isEmpty()
                && rulesAdded.isEmpty() && rulesRemoved.isEmpty()) {
            summary = "no changes";
        } else {
            StringBuilder sb = new StringBuilder();
            if (schemaVersionChanged) sb.append("schema version changed, ");
            if (policyIdChanged) sb.append("policy ID changed, ");
            if (catalogVersionChanged) sb.append("catalog version changed, ");
            if (!validatorsAdded.isEmpty()) sb.append("validators added, ");
            if (!validatorsRemoved.isEmpty()) sb.append("validators removed, ");
            if (!rulesAdded.isEmpty()) sb.append("rules added, ");
            if (!rulesRemoved.isEmpty()) sb.append("rules removed, ");
            // Remove trailing comma and space
            if (sb.length() > 0) sb.setLength(sb.length() - 2);
            summary = sb.toString();
        }

        return new DiffResult(
                schemaVersionChanged, policyIdChanged, catalogVersionChanged,
                validatorsAdded, validatorsRemoved,
                rulesAdded, rulesRemoved,
                summary);
    }
}
