package com.magrathea.trustengine.application.x509.certificate.csr;

import java.util.Optional;

/** Read boundary for the admitted proof profile selected by deployment configuration. */
@FunctionalInterface
public interface CsrProofProfiles {
    Optional<CsrProofProfile> selected();
}
