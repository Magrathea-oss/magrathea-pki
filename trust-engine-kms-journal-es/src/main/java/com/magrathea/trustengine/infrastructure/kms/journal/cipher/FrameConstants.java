package com.magrathea.trustengine.infrastructure.kms.journal.cipher;

import java.nio.charset.StandardCharsets;

/**
 * Frame constants for the signing-result journal wire protocol.
 *
 * <p>Identical wire format to the infrastructure-layer FrameConstants for
 * interoperability during migration. All buffer operations use {@code DataBuffer}.</p>
 */
public final class FrameConstants {
    public static final int GCM_NONCE_BYTES = 12;
    public static final int GCM_TAG_BITS = 128;
    public static final int REQUEST_BINDING_BYTES = 32;
    public static final int REQUEST_FINGERPRINT_BYTES = 32;
    public static final int MAX_OPERATION_ID_BYTES = 64;
    public static final int MAX_KEY_IDENTIFIER_BYTES = 128;
    public static final int MAX_RESULT_PLAINTEXT_BYTES = 128;
    public static final int MAX_TERMINAL_PLAINTEXT_BYTES = 1024;
    public static final int MAX_CALLER_IDENTITY_BYTES = 512;
    public static final int MAX_KEY_HANDLE_BYTES = 255;
    public static final int MAX_OPERATION_KIND_BYTES = 32;
    public static final int MAX_SIGNING_SCHEME_BYTES = 64;
    public static final short FRAME_VERSION = 1;
    public static final short TERMINAL_RESULT_FRAME = 1;
    public static final short RESERVATION_FRAME = 2;
    public static final short PRIMARY_RESULT_SEGMENT = 3;
    public static final short RECOVERY_RESULT_SEGMENT = 4;
    public static final short PRIMARY_RESERVATION_SEGMENT = 5;
    public static final short RECOVERY_RESERVATION_SEGMENT = 6;
    public static final byte LEGACY_RESERVATION_MARKER = 1;
    public static final byte TIMED_RESERVATION_PAYLOAD_VERSION = 2;
    public static final int TIMED_RESERVATION_PLAINTEXT_BYTES = Byte.BYTES + Long.BYTES + Integer.BYTES;
    public static final byte LEGACY_TERMINAL_PAYLOAD_VERSION = 1;
    public static final byte LINKED_TERMINAL_PAYLOAD_VERSION = 2;
    public static final byte TIMED_LINKED_TERMINAL_PAYLOAD_VERSION = 3;
    public static final int COMMITMENT_BYTES = 64;
    public static final byte SUCCESS_RESULT = 1;
    public static final byte FAILURE_RESULT = 2;
    public static final byte UNCERTAIN_RESULT = 3;
    public static final int MAX_FRAME_BYTES = 2048;
    private static final byte[] BINDING_DOMAIN =
            "MAG_MSRJ_REQUEST_BINDING_V1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] RESERVATION_COMMITMENT_DOMAIN =
            "MAG_MSRJ_RESERVATION_FRAME_COMMITMENT_V1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] FIXED_RESERVATION_COMMITMENT_DOMAIN =
            "MAG_MSRJ_FIXED_RESERVATION_COMMITMENT_V1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] TIMED_RESERVATION_COMMITMENT_DOMAIN =
            "MAG_MSRJ_TIMED_RESERVATION_COMMITMENT_V1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] TERMINAL_COMMITMENT_DOMAIN =
            "MAG_MSRJ_TERMINAL_FRAME_COMMITMENT_V1".getBytes(StandardCharsets.US_ASCII);

    public static byte[] bindingDomain() { return BINDING_DOMAIN.clone(); }
    public static byte[] reservationCommitmentDomain() { return RESERVATION_COMMITMENT_DOMAIN.clone(); }
    public static byte[] fixedReservationCommitmentDomain() { return FIXED_RESERVATION_COMMITMENT_DOMAIN.clone(); }
    public static byte[] timedReservationCommitmentDomain() { return TIMED_RESERVATION_COMMITMENT_DOMAIN.clone(); }
    public static byte[] terminalCommitmentDomain() { return TERMINAL_COMMITMENT_DOMAIN.clone(); }

    private FrameConstants() {}
}
