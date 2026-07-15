package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import java.util.Objects;

/** Authenticated exact request binding and complete-frame commitment of a durable reservation. */
public record CommittedSigningReservation(
        SigningRequestBinding binding,
        String reservationCommitment) {
    public CommittedSigningReservation {
        Objects.requireNonNull(binding, "binding");
        if (reservationCommitment == null || !reservationCommitment.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Invalid signing reservation commitment");
        }
    }
}
