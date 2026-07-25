package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import java.time.Instant;
import java.util.Objects;
/** Authenticated request binding, initial request time, and commitment of a durable reservation. */
public record CommittedSigningReservation(
        SigningRequestBinding binding,
        Instant initialRequestTime,
        String reservationCommitment) {
    public CommittedSigningReservation {
        Objects.requireNonNull(binding, "binding");
        Objects.requireNonNull(initialRequestTime, "initialRequestTime");
        if (reservationCommitment == null || !reservationCommitment.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Invalid signing reservation commitment");
        }
    }
}
