package com.magrathea.trustengine.infrastructure.kms.audit;

import com.magrathea.trustengine.kms.policy.PolicyDenialEvent;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import java.io.IOException;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * Segment/frame management for the policy-denial audit outbox.
 * <p>
 * Owns the extent structure, allocation records, event frames, marker frames,
 * and their state tracking.
 */
final class PolicyDenialSegmentManager {
    static final int PRIMARY_ORDINAL = 0;
    static final int RECOVERY_ORDINAL = 1;

    private final PolicyDenialRecordSerializer serializer;

    PolicyDenialSegmentManager(PolicyDenialRecordSerializer serializer) {
        this.serializer = serializer;
    }

    /**
     * Validates that an extent has no corrupt frames.
     */
    void rejectCorruptFrames(Extent extent) throws IOException {
        if (extent.primaryEvent().state() == FrameState.CORRUPT
                || extent.primaryMarker().state() == FrameState.CORRUPT
                || extent.recoveryEvent().state() == FrameState.CORRUPT
                || extent.recoveryMarker().state() == FrameState.CORRUPT) {
            throw new IOException(
                    "Policy-denial extent contains non-prefix corruption: "
                            + extent.primaryEvent().state() + "/"
                            + extent.primaryMarker().state() + "/"
                            + extent.recoveryEvent().state() + "/"
                            + extent.recoveryMarker().state());
        }
    }

    /**
     * Validates a complete event frame against its allocation.
     */
    void validateCompleteEvent(Allocation allocation, EventFrame frame)
            throws IOException {
        if (frame.state() != FrameState.COMPLETE) {
            return;
        }
        if (!MessageDigest.isEqual(frame.canonicalHash(), allocation.canonicalHash())
                || !MessageDigest.isEqual(
                        frame.canonicalHash(),
                        serializer.boundHash(
                                PolicyDenialRecordSerializer.CANONICAL_DOMAIN,
                                frame.canonical()))) {
            throw new IOException(
                    "Policy-denial canonical-event hash is mismatched");
        }
        PolicyDenialEvent event = serializer.decodeCanonical(frame.canonical());
        if (!event.policyEvaluationId().equals(allocation.policyEvaluationId())) {
            throw new IOException(
                    "Policy-denial allocation identity is mismatched");
        }
    }

    /**
     * Validates a complete marker frame against its allocation and selected event.
     */
    void validateCompleteMarker(
            Allocation allocation,
            MarkerFrame marker,
            EventFrame primary,
            EventFrame recovery) throws IOException {
        if (marker.state() != FrameState.COMPLETE) {
            return;
        }
        EventFrame selected = marker.selectedOrdinal() == PRIMARY_ORDINAL
                ? primary
                : marker.selectedOrdinal() == RECOVERY_ORDINAL ? recovery : null;
        if (selected == null
                || selected.state() != FrameState.COMPLETE
                || !MessageDigest.isEqual(
                        marker.allocationBinding(),
                        serializer.boundHash(
                                PolicyDenialRecordSerializer.ALLOCATION_BINDING_DOMAIN,
                                allocation.bytes()))
                || !MessageDigest.isEqual(
                        marker.eventFrameBinding(),
                        serializer.boundHash(
                                PolicyDenialRecordSerializer.EVENT_FRAME_BINDING_DOMAIN,
                                selected.bytes()))) {
            throw new IOException(
                    "Policy-denial marker binding is invalid");
        }
    }

    /**
     * Validates a recovery-path marker.
     */
    void validateRecoveryPath(Extent extent) throws IOException {
        MarkerFrame marker = extent.recoveryMarker();
        if (extent.primaryMarker().state() == FrameState.COMPLETE) {
            throw new IOException(
                    "Conflicting policy-denial commit markers");
        }
        if (marker.selectedOrdinal() == PRIMARY_ORDINAL) {
            if (extent.primaryEvent().state() != FrameState.COMPLETE
                    || extent.primaryMarker().state() != FrameState.TORN
                    || extent.recoveryEvent().state() != FrameState.EMPTY) {
                throw new IOException(
                        "Illegal primary-event recovery marker");
            }
        } else if (marker.selectedOrdinal() == RECOVERY_ORDINAL) {
            if (extent.primaryEvent().state() != FrameState.TORN
                    || extent.primaryMarker().state() != FrameState.EMPTY
                    || extent.recoveryEvent().state() != FrameState.COMPLETE) {
                throw new IOException(
                        "Illegal recovery-event marker");
            }
        } else {
            throw new IOException(
                    "Unsupported selected policy-denial event ordinal");
        }
    }

    /**
     * Validates a pending (incomplete) extent.
     */
    void validatePendingPath(Extent extent) throws IOException {
        if (extent.recoveryMarker().state() == FrameState.TORN) {
            throw new IOException(
                    "Policy-denial recovery marker is exhausted");
        }
        if (extent.primaryMarker().state() == FrameState.TORN) {
            if (extent.primaryEvent().state() != FrameState.COMPLETE
                    || extent.recoveryEvent().state() != FrameState.EMPTY) {
                throw new IOException(
                        "Illegal torn primary marker state");
            }
            return;
        }
        if (extent.primaryMarker().state() != FrameState.EMPTY) {
            throw new IOException("Illegal primary marker state");
        }
        if (extent.primaryEvent().state() == FrameState.EMPTY
                || extent.primaryEvent().state() == FrameState.COMPLETE) {
            if (extent.recoveryEvent().state() != FrameState.EMPTY) {
                throw new IOException(
                        "Recovery event precedes an unusable primary path");
            }
        } else if (extent.primaryEvent().state() == FrameState.TORN) {
            if (extent.recoveryEvent().state() == FrameState.TORN) {
                throw new IOException(
                        "Policy-denial recovery event is exhausted");
            }
        }
    }

    /**
     * Builds a committed event from an extent and marker.
     */
    CommittedEvent committedEvent(Extent extent, MarkerFrame marker)
            throws IOException {
        EventFrame selected = marker.selectedOrdinal() == PRIMARY_ORDINAL
                ? extent.primaryEvent()
                : extent.recoveryEvent();
        return new CommittedEvent(
                serializer.decodeCanonical(selected.canonical()),
                selected.canonical(),
                extent.allocation(),
                marker.ordinal(),
                marker.selectedOrdinal());
    }

    // --- Data types ---

    enum FrameState {
        EMPTY,
        COMPLETE,
        TORN,
        CORRUPT
    }

    record Allocation(
            long offset,
            int ordinal,
            PolicyEvaluationId policyEvaluationId,
            byte[] canonicalHash,
            byte[] bytes) {
    }

    record Extent(
            Allocation allocation,
            EventFrame primaryEvent,
            MarkerFrame primaryMarker,
            EventFrame recoveryEvent,
            MarkerFrame recoveryMarker) {
    }

    record CommittedEvent(
            PolicyDenialEvent event,
            byte[] canonical,
            Allocation allocation,
            int markerOrdinal,
            int selectedOrdinal) {
    }

    record EventFrame(
            FrameState state,
            int ordinal,
            byte[] canonicalHash,
            byte[] canonical,
            byte[] bytes) {

        static EventFrame empty() {
            return new EventFrame(FrameState.EMPTY, -1, null, null, new byte[0]);
        }

        static EventFrame complete(
                int ordinal,
                byte[] canonicalHash,
                byte[] canonical,
                byte[] bytes) {
            return new EventFrame(
                    FrameState.COMPLETE, ordinal, canonicalHash, canonical, bytes);
        }

        static EventFrame torn(byte[] bytes) {
            return new EventFrame(FrameState.TORN, -1, null, null, bytes);
        }

        static EventFrame corrupt(byte[] bytes) {
            return new EventFrame(FrameState.CORRUPT, -1, null, null, bytes);
        }
    }

    record MarkerFrame(
            FrameState state,
            int ordinal,
            int selectedOrdinal,
            byte[] allocationBinding,
            byte[] eventFrameBinding,
            byte[] bytes) {

        static MarkerFrame empty() {
            return new MarkerFrame(
                    FrameState.EMPTY, -1, -1, null, null, new byte[0]);
        }

        static MarkerFrame complete(
                int ordinal,
                int selectedOrdinal,
                byte[] allocationBinding,
                byte[] eventFrameBinding,
                byte[] bytes) {
            return new MarkerFrame(
                    FrameState.COMPLETE,
                    ordinal,
                    selectedOrdinal,
                    allocationBinding,
                    eventFrameBinding,
                    bytes);
        }

        static MarkerFrame torn(byte[] bytes) {
            return new MarkerFrame(
                    FrameState.TORN, -1, -1, null, null, bytes);
        }

        static MarkerFrame corrupt(byte[] bytes) {
            return new MarkerFrame(
                    FrameState.CORRUPT, -1, -1, null, null, bytes);
        }
    }
}
