package com.magrathea.trustengine.x509.deployment.policy;

import java.util.regex.Pattern;

public record ValidatorCatalogVersion(String value) {
    private static final Pattern VALIDATOR_CATALOG_VERSION_GRAMMAR = Pattern.compile("validator-catalog-v[1-9][0-9]*");

    public ValidatorCatalogVersion {
        if (value == null || !VALIDATOR_CATALOG_VERSION_GRAMMAR.matcher(value).matches()) {
            throw new IllegalArgumentException("Validator catalog version must match the grammar validator-catalog-v<version>");
        }
    }
}
