package com.magrathea.trustengine.x509.deployment.policy;

import java.util.Collection;
import java.util.HashSet;
import java.util.List;

public record ValidatorCatalog(ValidatorCatalogVersion version, Collection<ValidatorId> validators) {

    public ValidatorCatalog {
        if (version == null) {
            throw new IllegalArgumentException("ValidatorCatalog version must not be null");
        }
        if (validators == null || validators.isEmpty()) {
            throw new IllegalArgumentException("ValidatorCatalog requires at least one validator");
        }
        var seen = new HashSet<String>();
        for (var v : validators) {
            if (!seen.add(v.value())) {
                throw new IllegalArgumentException("Duplicate validator IDs are not allowed");
            }
        }
        validators = List.copyOf(validators);
    }
}
