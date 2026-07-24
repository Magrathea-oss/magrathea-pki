package com.magrathea.trustengine.x509.deployment.policy;

import java.util.regex.Pattern;

public record DeploymentPolicySchemaVersion(String value) {
    private static final Pattern DEPLOYMENT_POLICY_SCHEMA_VERSION_GRAMMAR = Pattern.compile("deployment-policy-v[1-9][0-9]*");

    public DeploymentPolicySchemaVersion {
        if (value == null || !DEPLOYMENT_POLICY_SCHEMA_VERSION_GRAMMAR.matcher(value).matches()) {
            throw new IllegalArgumentException("Deployment policy schema version must match the grammar deployment-policy-v<version>");
        }
    }
}
