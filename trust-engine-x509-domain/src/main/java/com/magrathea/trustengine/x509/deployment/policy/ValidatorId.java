package com.magrathea.trustengine.x509.deployment.policy;

import java.util.regex.Pattern;

public record ValidatorId(String value) {
    private static final Pattern VALIDATOR_ID_GRAMMAR = Pattern.compile("validator-[a-z][a-z0-9-]*[a-z0-9]");

    public ValidatorId {
        if (value == null || !VALIDATOR_ID_GRAMMAR.matcher(value).matches()) {
            throw new IllegalArgumentException("Validator ID must match the grammar validator-<name>");
        }
    }
}
