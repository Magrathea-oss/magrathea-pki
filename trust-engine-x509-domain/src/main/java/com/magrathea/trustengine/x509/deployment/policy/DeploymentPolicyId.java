package com.magrathea.trustengine.x509.deployment.policy;

import java.util.regex.Pattern;

public record DeploymentPolicyId(String value) {
    private static final Pattern V1_GRAMMAR = Pattern.compile("deployment-policy-v1-sha256-[0-9a-f]{64}");

    public DeploymentPolicyId {
        if (value == null || !V1_GRAMMAR.matcher(value).matches()) {
            throw new IllegalArgumentException("Deployment policy ID must match the complete v1 grammar");
        }
    }
}
