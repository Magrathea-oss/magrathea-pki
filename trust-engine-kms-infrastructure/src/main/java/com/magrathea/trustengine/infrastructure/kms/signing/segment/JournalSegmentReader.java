package com.magrathea.trustengine.infrastructure.kms.signing.segment;

import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.FrameCipher;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Map;

/**
 * Segment reading operations for the signing-result journal.
 * <p>
 * Wraps read delegation to {@link RestrictedSigningResultSegments}
 * and {@link RestrictedSigningReservationSegments}.
 */
final class JournalSegmentReader {
    private final RestrictedSigningResultSegments segments;
    private final RestrictedSigningReservationSegments reservationSegments;
    private final FrameCipher cipher;

    JournalSegmentReader(
            RestrictedSigningResultSegments segments,
            RestrictedSigningReservationSegments reservationSegments,
            FrameCipher cipher) {
        this.segments = segments;
        this.reservationSegments = reservationSegments;
        this.cipher = cipher;
    }

    /**
     * Reads a segment pair for the given commitment.
     */
    RestrictedSigningResultSegments.SegmentPair readSegmentPair(
            String commitment,
            SigningResultJournalKeys keys,
            boolean reestablishDurability) throws IOException, GeneralSecurityException {
        return segments.read(commitment, keys, reestablishDurability);
    }

    /**
     * Reads a reservation allocation pair for the given allocation.
     */
    RestrictedSigningReservationSegments.Pair readReservationPair(
            RestrictedSigningReservationSegments.Allocation allocation,
            SigningResultJournalKeys keys) throws IOException, GeneralSecurityException {
        return reservationSegments.read(allocation, keys);
    }

    /**
     * Reads all stored allocations from reservation segments.
     */
    java.util.List<RestrictedSigningReservationSegments.StoredAllocation> readAllAllocations(
            SigningResultJournalKeyProvider keyProvider,
            boolean reestablishDurability) throws IOException, GeneralSecurityException {
        return reservationSegments.readAll(keyProvider, reestablishDurability);
    }

    /**
     * Returns the locator for an operation ID in reservation segments.
     */
    String locator(SigningOperationId operationId) {
        return reservationSegments.locator(operationId);
    }

    /**
     * Returns retained key identifiers from reservation segments.
     */
    Map<SigningOperationId, String> retainedKeyIdentifiers() throws IOException {
        return reservationSegments.retainedKeyIdentifiers();
    }

    /**
     * Returns retained initial request times from reservation segments.
     */
    Map<SigningOperationId, Instant> retainedInitialRequestTimes(
            SigningResultJournalKeyProvider keyProvider)
            throws IOException, GeneralSecurityException {
        return reservationSegments.retainedInitialRequestTimes(keyProvider);
    }

    /**
     * Returns the assigned nonce for a segment slot.
     */
    byte[] assignedSegmentNonce(
            SigningResultJournalKeys keys,
            String commitment,
            RestrictedSigningResultSegments.Role role,
            int nonceBytes) throws IOException, GeneralSecurityException {
        return segments.assignedNonce(keys, commitment, role, nonceBytes);
    }

    /**
     * Returns the assigned nonce for a reservation slot.
     */
    byte[] assignedReservationNonce(
            SigningResultJournalKeys keys,
            RestrictedSigningReservationSegments.Allocation allocation,
            RestrictedSigningReservationSegments.Role role,
            int nonceBytes) throws IOException, GeneralSecurityException {
        return reservationSegments.assignedNonce(keys, allocation, role, nonceBytes);
    }

    /**
     * Returns the allocated capacity from both segment stores.
     */
    long allocatedCapacity() throws IOException {
        return segments.allocatedCapacity() + reservationSegments.allocatedCapacity();
    }

    /**
     * Returns additional capacity required for a locator.
     */
    long additionalReservationCapacity(String locator) {
        return reservationSegments.additionalCapacityRequired(locator);
    }

    /**
     * Returns additional capacity required for a commitment.
     */
    long additionalSegmentCapacity(String commitment) {
        return segments.additionalCapacityRequired(commitment);
    }

    /**
     * Returns the logical journal paths.
     */
    java.util.List<Path> segmentPaths() throws IOException {
        return segments.paths();
    }

    /**
     * Returns the allocation count from reservation segments.
     */
    int allocationCount() throws IOException {
        return reservationSegments.allocationCount();
    }
}
