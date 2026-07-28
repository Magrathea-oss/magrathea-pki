package com.magrathea.trustengine.application.x509.ca.hierarchy;

import java.util.Objects;

/**
 * Command to find a CA by its subject Distinguished Name.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-004.
 *
 * @param subject the subject Distinguished Name to search for
 */
public record FindCaCommand(
        String subject) {

    public FindCaCommand {
        Objects.requireNonNull(subject, "subject must not be null");
        if (subject.isEmpty()) {
            throw new IllegalArgumentException("subject must not be empty");
        }
    }
}
