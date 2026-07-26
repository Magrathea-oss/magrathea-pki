package com.magrathea.trustengine.infrastructure.kms.audit;

import com.magrathea.trustengine.application.kms.audit.SigningAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningFailureAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningIntentAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningSuccessAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningUncertainAuditEvent;
import com.magrathea.trustengine.kms.signing.SigningAuditEventId;
import java.io.IOException;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * Segment/frame management for the signing audit outbox.
 * <p>
 * Owns slot management, segment probing, marker selection, and state tracking.
 */
final class SigningAuditSegmentManager {
    static final int PRIMARY_SEGMENT_OFFSET =
            SigningAuditRecordSerializer.ALLOCATION_BYTES;
    static final int RECOVERY_SEGMENT_OFFSET =
            PRIMARY_SEGMENT_OFFSET + SigningAuditRecordSerializer.SEGMENT_BYTES;
    static final int PRIMARY_COMMIT_OFFSET =
            RECOVERY_SEGMENT_OFFSET + SigningAuditRecordSerializer.SEGMENT_BYTES;
    static final int RECOVERY_COMMIT_OFFSET =
            PRIMARY_COMMIT_OFFSET + SigningAuditRecordSerializer.COMMIT_MARKER_BYTES;
    static final int SLOT_BYTES =
            RECOVERY_COMMIT_OFFSET + SigningAuditRecordSerializer.COMMIT_MARKER_BYTES;

    private final SigningAuditRecordSerializer serializer;

    SigningAuditSegmentManager(SigningAuditRecordSerializer serializer) {
        this.serializer = serializer;
    }

    /**
     * Validates the segment matrix legality.
     */
    void requireLegalSegmentMatrix(SegmentProbe primary, SegmentProbe recovery)
            throws IOException {
        if ((primary.state() == SegmentState.EMPTY
                || primary.state() == SegmentState.COMPLETE)
                && recovery.state() != SegmentState.EMPTY) {
            throw new IOException(
                    "Unexpected signing audit recovery segment bytes");
        }
        if (primary.state() == SegmentState.INVALID
                && recovery.state() == SegmentState.INVALID) {
            throw new IOException(
                    "Both immutable signing audit event segments are invalid");
        }
    }

    /**
     * Validates that a segment matches its allocated identity.
     */
    void requireSegmentIdentity(
            SegmentProbe segment,
            SigningAuditEventId allocatedIdentity) throws IOException {
        if (segment.state() == SegmentState.COMPLETE
                && !serializer.decodeFrame(segment.frame())
                        .eventId().equals(allocatedIdentity)) {
            throw new IOException(
                    "Signing audit segment identity is mismatched");
        }
    }

    /**
     * Selects the committed marker from a pair of marker probes.
     */
    MarkerProbe selectCommittedMarker(
            byte[] allocation,
            SegmentProbe primary,
            SegmentProbe recovery,
            MarkerProbe firstMarker,
            MarkerProbe secondMarker) throws IOException {
        if (firstMarker.state() == MarkerState.EMPTY) {
            if (secondMarker.state() != MarkerState.EMPTY) {
                throw new IOException(
                        "Signing audit commit marker attempts are out of order");
            }
            return null;
        }
        if (firstMarker.state() == MarkerState.VALID) {
            if (secondMarker.state() != MarkerState.EMPTY) {
                throw new IOException(
                        "Signing audit commit marker has extra sibling bytes");
            }
            requireSelectedMarker(firstMarker, primary, recovery);
            return firstMarker;
        }

        SegmentCopy retryCopy = selectableCopy(primary, recovery);
        byte[] retryFrame = retryCopy == SegmentCopy.PRIMARY
                ? primary.frame()
                : recovery.frame();
        if (!isExactTornMarkerAttempt(
                firstMarker, allocation, retryCopy, retryFrame)) {
            throw new IOException(
                    "Signing audit first commit marker attempt is invalid");
        }
        if (secondMarker.state() == MarkerState.EMPTY) {
            return null;
        }
        if (secondMarker.state() != MarkerState.VALID) {
            throw new IOException(
                    "Signing audit second commit marker attempt is invalid");
        }
        requireSelectedMarker(secondMarker, primary, recovery);
        if (secondMarker.copy() != retryCopy.token()) {
            throw new IOException(
                    "Signing audit marker retry selected a different segment");
        }
        return secondMarker;
    }

    SegmentCopy selectableCopy(
            SegmentProbe primary,
            SegmentProbe recovery) throws IOException {
        if (primary.state() == SegmentState.COMPLETE
                && recovery.state() == SegmentState.EMPTY) {
            return SegmentCopy.PRIMARY;
        }
        if (primary.state() == SegmentState.INVALID
                && recovery.state() == SegmentState.COMPLETE) {
            return SegmentCopy.RECOVERY;
        }
        throw new IOException(
                "Signing audit marker exists without a selectable segment");
    }

    void requireSelectedMarker(
            MarkerProbe marker,
            SegmentProbe primary,
            SegmentProbe recovery) throws IOException {
        SegmentCopy selected = selectableCopy(primary, recovery);
        SegmentProbe segment = selected == SegmentCopy.PRIMARY
                ? primary : recovery;
        if (marker.copy() != selected.token()
                || !MessageDigest.isEqual(
                        marker.frameBinding(),
                        serializer.boundHash(
                                SigningAuditRecordSerializer.FRAME_BINDING_DOMAIN,
                                segment.frame()))) {
            throw new IOException(
                    "Committed signing audit segment binding is invalid");
        }
    }

    boolean isExactTornMarkerAttempt(
            MarkerProbe marker,
            byte[] allocation,
            SegmentCopy selectedCopy,
            byte[] frame) {
        if (marker.state() != MarkerState.INVALID
                || marker.bytes() == null) {
            return false;
        }
        byte[] expected = serializer.encodeCommitMarker(
                allocation, selectedCopy.token(), frame);
        for (int prefixLength = 1; prefixLength < expected.length;
                prefixLength++) {
            if (Arrays.equals(
                    marker.bytes(), 0, prefixLength,
                    expected, 0, prefixLength)
                    && SigningAuditRecordSerializer.allZero(
                            marker.bytes(), prefixLength,
                            marker.bytes().length)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Validates that an event matches the expected frame bytes.
     */
    void requireExactEvent(
            byte[] frame, SigningAuditEvent expected) throws IOException {
        SigningAuditEvent stored = serializer.decodeFrame(frame);
        boolean commonBindingMatches = stored.eventId().equals(expected.eventId())
                && stored.type().equals(expected.type())
                && stored.callerIdentity().equals(expected.callerIdentity())
                && stored.keyHandle().equals(expected.keyHandle())
                && stored.operationKind().equals(expected.operationKind())
                && stored.signingScheme().equals(expected.signingScheme())
                && stored.requestFingerprint().equals(expected.requestFingerprint())
                && stored.initialRequestTime().equals(expected.initialRequestTime())
                && stored.occurredAt().equals(expected.occurredAt());
        // eventBindingMatches uses pattern matching on sealed types
        boolean eventBindingMatches = switch (stored) {
            case SigningIntentAuditEvent intent ->
                expected instanceof SigningIntentAuditEvent candidate
                && intent.reservationCommitment().equals(
                        candidate.reservationCommitment());
            case SigningSuccessAuditEvent success ->
                expected instanceof SigningSuccessAuditEvent candidate
                && success.outcome().equals(candidate.outcome())
                && success.terminalResultCommitment().equals(
                        candidate.terminalResultCommitment());
            case SigningFailureAuditEvent failure ->
                expected instanceof SigningFailureAuditEvent candidate
                && failure.outcome().equals(candidate.outcome())
                && failure.terminalResultCommitment().equals(
                        candidate.terminalResultCommitment());
            case SigningUncertainAuditEvent uncertain ->
                expected instanceof SigningUncertainAuditEvent candidate
                && uncertain.outcome().equals(candidate.outcome())
                && uncertain.terminalResultCommitment().equals(
                        candidate.terminalResultCommitment());
        };
        if (!commonBindingMatches || !eventBindingMatches) {
            throw new IOException("AUDIT_EVENT_IDENTITY_CONFLICT");
        }
    }

    // --- Data types ---

    enum SegmentState {
        EMPTY,
        COMPLETE,
        INVALID
    }

    record SegmentProbe(SegmentState state, byte[] frame) {
        static SegmentProbe empty() {
            return new SegmentProbe(SegmentState.EMPTY, null);
        }

        static SegmentProbe complete(byte[] frame) {
            return new SegmentProbe(SegmentState.COMPLETE, frame);
        }

        static SegmentProbe invalid() {
            return new SegmentProbe(SegmentState.INVALID, null);
        }
    }

    enum MarkerState {
        EMPTY,
        VALID,
        INVALID
    }

    record MarkerProbe(
            MarkerState state,
            short copy,
            byte[] frameBinding,
            byte[] bytes) {
        static MarkerProbe empty() {
            return new MarkerProbe(
                    MarkerState.EMPTY, (short) 0, null, null);
        }

        static MarkerProbe valid(short copy, byte[] frameBinding) {
            return new MarkerProbe(
                    MarkerState.VALID, copy, frameBinding, null);
        }

        static MarkerProbe invalid(byte[] bytes) {
            return new MarkerProbe(
                    MarkerState.INVALID, (short) 0, null, bytes);
        }
    }

    enum SegmentCopy {
        PRIMARY(SigningAuditRecordSerializer.PRIMARY_COPY),
        RECOVERY(SigningAuditRecordSerializer.RECOVERY_COPY);

        private final short token;

        SegmentCopy(short token) {
            this.token = token;
        }

        short token() {
            return token;
        }
    }

    record Slot(
            long offset,
            SigningAuditEventId eventId,
            byte[] allocation,
            MarkerProbe firstMarker,
            MarkerProbe secondMarker) {
    }
}
