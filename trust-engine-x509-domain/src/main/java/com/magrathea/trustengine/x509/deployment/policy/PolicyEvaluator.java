package com.magrathea.trustengine.x509.deployment.policy;

import com.magrathea.trustengine.x509.profile.CertificateProfileId;

public record PolicyEvaluator(ValidatorCatalog catalog) {

    public PolicyEvaluator {
        if (catalog == null) {
            throw new IllegalArgumentException("PolicyEvaluator catalog must not be null");
        }
    }

    public EvaluationResult evaluate(DeploymentPolicySnapshot snapshot, CertificateProfileId profileId) {
        if (snapshot == null) {
            throw new IllegalArgumentException("snapshot must not be null");
        }
        if (profileId == null) {
            throw new IllegalArgumentException("profileId must not be null");
        }

        var rules = snapshot.rules();
        if (rules == null || rules.isEmpty()) {
            return new EvaluationResult(false, "no applicable rule");
        }

        for (var rule : rules) {
            var validatorId = rule.validatorId();
            boolean found = false;
            for (var v : catalog.validators()) {
                if (v.equals(validatorId)) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                return new EvaluationResult(false, "validator not found: " + validatorId.value());
            }
        }

        boolean hasAdmit = false;
        for (var rule : rules) {
            if ("admit".equals(rule.action())) {
                hasAdmit = true;
                break;
            }
        }

        if (hasAdmit) {
            return new EvaluationResult(true, "policy allows");
        }
        return new EvaluationResult(false, "no applicable rule");
    }
}
