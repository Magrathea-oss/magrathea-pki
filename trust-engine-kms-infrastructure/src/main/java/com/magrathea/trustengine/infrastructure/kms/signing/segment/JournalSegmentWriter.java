package com.magrathea.trustengine.infrastructure.kms.signing.segment;

import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.FrameCipher;
import java.io.IOException;
import java.security.GeneralSecurityException;

/**
 * Segment writing operations for the signing-result journal.
 * <p>
 * Wraps write delegation to {@link RestrictedSigningResultSegments}
 * and {@link RestrictedSigningReservationSegments}.
 */
final class JournalSegmentWriter {
    private final RestrictedSigningResultSegments segments;
    private final RestrictedSigningReservationSegments reservationSegments;
    private final FrameCipher cipher;

    JournalSegmentWriter(
            RestrictedSigningResultSegments segments,
            RestrictedSigningReservationSegments reservationSegments,
            FrameCipher cipher) {
        this.segments = segments;
        this.reservationSegments = reservationSegments;
        this.cipher = cipher;
    }

    /**
     * Ensures a reservation allocation is written to reservation segments.
     */
    void ensureAllocated(
            RestrictedSigningReservationSegments.Allocation allocation,
            SigningResultJournalKeys keys) throws IOException, GeneralSecurityException {
        reservationSegments.ensureAllocated(allocation, keys);
    }

    /**
     * Commits a reservation frame to reservation segments.
     */
    void commitReservation(
            RestrictedSigningReservationSegments.Allocation allocation,
            SigningResultJournalKeys keys,
            RestrictedSigningReservationSegments.Role role,
            byte[] frame) throws IOException, GeneralSecurityException {
        reservationSegments.commit(allocation, keys, role, frame);
    }

    /**
     * Reserves capacity in result segments for a commitment.
     */
    void reserveSegment(String commitment, SigningResultJournalKeys keys)
            throws IOException, GeneralSecurityException {
        segments.reserve(commitment, keys);
    }

    /**
     * Commits a terminal result frame to result segments.
     */
    String commitSegment(
            String commitment,
            SigningResultJournalKeys keys,
            RestrictedSigningResultSegments.Role role,
            byte[] frame) throws IOException, GeneralSecurityException {
        return segments.commit(commitment, keys, role, frame);
    }
}
