package com.magrathea.trustengine.x509.certificate.issuance;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

public final class ValidityComputer {

    public static Instant computeNotAfter(Instant notBefore, int validityDays) {
        return notBefore.plus(validityDays, ChronoUnit.DAYS);
    }

    private ValidityComputer() {
        // utility class
    }
}
