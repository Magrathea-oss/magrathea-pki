package spec.com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.encryption.MagnonceAuthority;
import com.magrathea.trustengine.kms.encryption.MagnonceAuthorityStateBasename;
import com.magrathea.trustengine.kms.encryption.MagnonceAuthorityStateBasename.State;
import com.magrathea.trustengine.kms.encryption.NonceFixedField;
import com.magrathea.trustengine.kms.key.KeyHandle;

import java.lang.reflect.InvocationTargetException;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

public class MagnonceAuthorityStateBasenameSpec extends MagnonceAuthorityStateBasenameSpecSupport {
    private static final UUID TOKEN = UUID.fromString("123e4567-e89b-42d3-a456-426614174000");
    private static final String OPEN_ZERO =
            "magnonce-v1-OPEN-0000000000-123e4567-e89b-42d3-a456-426614174000-"
                    + "3483adb596f3262d1a69e7cf0f146fca9612ec0efd47291ec9b30a120396c881.authority";
    private static final String OPEN_LAST =
            "magnonce-v1-OPEN-4294967295-123e4567-e89b-42d3-a456-426614174000-"
                    + "3287e968bd729b7a4d9a1c6d5d447a343dc19d9365e982db5359857b00bb244c.authority";
    private static final String CLOSED_ZERO =
            "magnonce-v1-CLOSED-0000000000-123e4567-e89b-42d3-a456-426614174000-"
                    + "f20ed17ecb8185848bb1c2a70fe69a98fb10d33742c04d1f463077033f700726.authority";
    private static final String CLOSED_TERMINAL =
            "magnonce-v1-CLOSED-4294967296-123e4567-e89b-42d3-a456-426614174000-"
                    + "86cc491bfa867c670892f274816ef74488eb6b82c283812c7cbc71c7202c20a5.authority";

    /**
     * Accepted ADR 0013; REQ-KMS-ENCRYPTION-005 cases 01, 18, 19, 22, 23, and 34 —
     * features/kms/key-encryption.feature.
     */
    public void it_represents_only_canonical_checksum_bound_magnonce_authority_state_basenames() {
        MagnonceAuthority authority = canonicalAuthority();

        shouldBeARecord();
        beConstructedWith(authority, State.OPEN, 0L, TOKEN);
        authority().shouldReturn(authority);
        state().shouldReturn(State.OPEN);
        nextCounter().shouldReturn(0L);
        token().shouldReturn(TOKEN);
        value().shouldReturn(OPEN_ZERO);

        MagnonceAuthorityStateBasename initial =
                new MagnonceAuthorityStateBasename(authority, State.OPEN, 0L, TOKEN);
        shouldEqual(initial.authority(), authority);
        shouldEqual(initial.state(), State.OPEN);
        shouldEqual(initial.nextCounter(), 0L);
        shouldEqual(initial.token(), TOKEN);
        shouldEqual(initial.value(), OPEN_ZERO);
        shouldEqual(MagnonceAuthorityStateBasename.parse(authority, OPEN_ZERO), initial);
        shouldEqual(
                MagnonceAuthorityStateBasename.parse(authority, initial.value()).value(),
                initial.value());

        assertRoundTrip(authority, State.OPEN, 4_294_967_295L, OPEN_LAST);
        assertRoundTrip(authority, State.CLOSED, 0L, CLOSED_ZERO);
        assertRoundTrip(authority, State.CLOSED, 4_294_967_296L, CLOSED_TERMINAL);

        shouldEqual(
                MagnonceAuthorityStateBasename.class.getRecordComponents()[1].getType(),
                MagnonceAuthorityStateBasename.State.class);
        assertNoPackageLevelState();

        assertInvalid(() -> new MagnonceAuthorityStateBasename(null, State.OPEN, 0L, TOKEN));
        assertInvalid(() -> new MagnonceAuthorityStateBasename(authority, null, 0L, TOKEN));
        assertInvalid(() -> new MagnonceAuthorityStateBasename(authority, State.OPEN, -1L, TOKEN));
        assertInvalid(() -> new MagnonceAuthorityStateBasename(
                authority, State.OPEN, 4_294_967_296L, TOKEN));
        assertInvalid(() -> new MagnonceAuthorityStateBasename(authority, State.CLOSED, -1L, TOKEN));
        assertInvalid(() -> new MagnonceAuthorityStateBasename(
                authority, State.CLOSED, 4_294_967_297L, TOKEN));
        assertInvalid(() -> new MagnonceAuthorityStateBasename(authority, State.OPEN, 0L, null));
        assertInvalid(() -> new MagnonceAuthorityStateBasename(
                authority,
                State.OPEN,
                0L,
                UUID.fromString("123e4567-e89b-52d3-a456-426614174000")));
        assertInvalid(() -> new MagnonceAuthorityStateBasename(
                authority,
                State.OPEN,
                0L,
                UUID.fromString("123e4567-e89b-42d3-7456-426614174000")));

        MagnonceAuthority otherAuthority = new MagnonceAuthority(
                new KeyHandle("key-e\u0301"),
                new NonceFixedField(new byte[] {0, 1, 2, 3, 4, 5, 6, 7}));
        assertInvalid(() -> MagnonceAuthorityStateBasename.parse(otherAuthority, OPEN_ZERO));
        assertInvalid(() -> MagnonceAuthorityStateBasename.parse(null, OPEN_ZERO));
        assertInvalid(() -> MagnonceAuthorityStateBasename.parse(authority, null));

        for (String invalid : List.of(
                OPEN_ZERO.replace("-OPEN-", "-open-"),
                OPEN_ZERO.replace("-OPEN-", "-READY-"),
                OPEN_ZERO.replace("-0000000000-", "-000000000-"),
                OPEN_ZERO.replace("-0000000000-", "-00000000000-"),
                OPEN_ZERO.replace("-0000000000-", "-+000000000-"),
                OPEN_ZERO.replace("-0000000000-", "- 0000000000-"),
                OPEN_ZERO.replace("-0000000000-", "-4294967296-"),
                CLOSED_TERMINAL.replace("-4294967296-", "-4294967297-"),
                OPEN_ZERO.replace("123e4567", "123E4567"),
                OPEN_ZERO.replace("-42d3-", "-52d3-"),
                OPEN_ZERO.replace("-a456-", "-7456-"),
                OPEN_ZERO.replace("3483adb5", "3483ADB5"),
                OPEN_ZERO.replace("3483adb5", "0483adb5"),
                OPEN_ZERO.replace(".authority", ".AUTHORITY"),
                OPEN_ZERO + " ")) {
            assertInvalid(() -> MagnonceAuthorityStateBasename.parse(authority, invalid));
        }
    }

    /**
     * Accepted ADR 0013; REQ-KMS-ENCRYPTION-005 cases 04, 05, and 18 —
     * features/kms/key-encryption.feature.
     */
    public void it_reserves_the_current_open_counter_into_a_nonce_and_checksum_bound_successor() {
        MagnonceAuthority authority = canonicalAuthority();
        MagnonceAuthorityStateBasename initial =
                new MagnonceAuthorityStateBasename(authority, State.OPEN, 0L, TOKEN);
        UUID firstSuccessorToken =
                UUID.fromString("223e4567-e89b-42d3-a456-426614174001");

        MagnonceAuthorityStateBasename.Reservation first = initial.reserve(firstSuccessorToken);
        shouldEqual(first.selectedCounter(), 0L);
        assertNonce(first, new byte[] {0, 1, 2, 3, 4, 5, 6, (byte) 255, 0, 0, 0, 0});
        shouldEqual(first.successor().authority(), authority);
        shouldEqual(first.successor().state(), State.OPEN);
        shouldEqual(first.successor().nextCounter(), 1L);
        shouldEqual(first.successor().token(), firstSuccessorToken);
        shouldEqual(
                first.successor().value(),
                "magnonce-v1-OPEN-0000000001-223e4567-e89b-42d3-a456-426614174001-"
                        + "fc5c6f3654cd2bd8f1e3807c78fca7998177c8ca2b53f31c7bf23964cd3f53a8"
                        + ".authority");
        shouldEqual(
                MagnonceAuthorityStateBasename.parse(authority, first.successor().value()),
                first.successor());

        byte[] exposedNonce = first.nonce();
        exposedNonce[0] = 99;
        assertNonce(first, new byte[] {0, 1, 2, 3, 4, 5, 6, (byte) 255, 0, 0, 0, 0});
        MagnonceAuthorityStateBasename.Reservation equalFirst =
                initial.reserve(firstSuccessorToken);
        shouldEqual(first, equalFirst);
        shouldEqual(first.hashCode(), equalFirst.hashCode());

        UUID bigEndianSuccessorToken =
                UUID.fromString("323e4567-e89b-42d3-a456-426614174002");
        MagnonceAuthorityStateBasename.Reservation bigEndian =
                new MagnonceAuthorityStateBasename(
                                authority, State.OPEN, 16_909_060L, TOKEN)
                        .reserve(bigEndianSuccessorToken);
        shouldEqual(bigEndian.selectedCounter(), 16_909_060L);
        assertNonce(
                bigEndian,
                new byte[] {0, 1, 2, 3, 4, 5, 6, (byte) 255, 1, 2, 3, 4});
        shouldEqual(
                bigEndian.successor().value(),
                "magnonce-v1-OPEN-0016909061-323e4567-e89b-42d3-a456-426614174002-"
                        + "6892c39b4a6d05d4494f4359ac9df304aa918914d4b1acdd767764899cf05b95"
                        + ".authority");

        UUID finalSuccessorToken =
                UUID.fromString("423e4567-e89b-42d3-a456-426614174003");
        MagnonceAuthorityStateBasename.Reservation last =
                new MagnonceAuthorityStateBasename(
                                authority, State.OPEN, 4_294_967_295L, TOKEN)
                        .reserve(finalSuccessorToken);
        shouldEqual(last.selectedCounter(), 4_294_967_295L);
        assertNonce(
                last,
                new byte[] {
                    0, 1, 2, 3, 4, 5, 6, (byte) 255,
                    (byte) 255, (byte) 255, (byte) 255, (byte) 255
                });
        shouldEqual(last.successor().state(), State.CLOSED);
        shouldEqual(last.successor().nextCounter(), 4_294_967_296L);
        shouldEqual(
                last.successor().value(),
                "magnonce-v1-CLOSED-4294967296-423e4567-e89b-42d3-a456-426614174003-"
                        + "24ec9ea8db82b0212521f9be1e8ba01a38047e68e2c7a52f742aa4b30960bdf5"
                        + ".authority");

        assertInvalid(() -> initial.reserve(TOKEN));
        assertInvalid(() -> initial.reserve(null));
        assertInvalid(() -> initial.reserve(
                UUID.fromString("223e4567-e89b-52d3-a456-426614174001")));
        assertInvalid(() -> initial.reserve(
                UUID.fromString("223e4567-e89b-42d3-7456-426614174001")));
        assertReservationPrevented(() -> new MagnonceAuthorityStateBasename(
                        authority, State.CLOSED, 7L, TOKEN)
                .reserve(firstSuccessorToken));
    }

    /**
     * Accepted ADR 0013; REQ-KMS-ENCRYPTION-005 cases 19 and 33 —
     * features/kms/key-encryption.feature.
     */
    public void it_distinguishes_terminal_exhaustion_from_lifecycle_closed_allocation() {
        MagnonceAuthority authority = canonicalAuthority();
        MagnonceAuthorityStateBasename terminal = new MagnonceAuthorityStateBasename(
                authority, State.CLOSED, 4_294_967_296L, TOKEN);

        assertExhausted(() -> terminal.reserve(null));
        shouldEqual(terminal.state(), State.CLOSED);
        shouldEqual(terminal.nextCounter(), 4_294_967_296L);
        shouldEqual(terminal.value(), CLOSED_TERMINAL);

        MagnonceAuthorityStateBasename lifecycleClosed = new MagnonceAuthorityStateBasename(
                authority, State.CLOSED, 7L, TOKEN);
        String exactLifecycleClosedValue = lifecycleClosed.value();
        UUID unusedSuccessorToken = UUID.fromString("623e4567-e89b-42d3-a456-426614174005");

        assertInvalid(() -> lifecycleClosed.reserve(unusedSuccessorToken));
        shouldEqual(lifecycleClosed.state(), State.CLOSED);
        shouldEqual(lifecycleClosed.nextCounter(), 7L);
        shouldEqual(lifecycleClosed.value(), exactLifecycleClosedValue);
    }

    /**
     * Accepted ADR 0013; REQ-KMS-ENCRYPTION-005 cases 30, 31, 32, and 34 —
     * features/kms/key-encryption.feature.
     */
    public void it_closes_admission_without_consuming_a_counter_and_keeps_closed_state_unchanged() {
        MagnonceAuthority authority = canonicalAuthority();
        MagnonceAuthorityStateBasename open = new MagnonceAuthorityStateBasename(
                authority, State.OPEN, 16_909_060L, TOKEN);
        UUID closureToken = UUID.fromString("523e4567-e89b-42d3-a456-426614174004");

        MagnonceAuthorityStateBasename closed = open.close(closureToken);
        shouldEqual(closed.authority(), authority);
        shouldEqual(closed.state(), State.CLOSED);
        shouldEqual(closed.nextCounter(), 16_909_060L);
        shouldEqual(closed.token(), closureToken);
        shouldEqual(
                closed.value(),
                "magnonce-v1-CLOSED-0016909060-523e4567-e89b-42d3-a456-426614174004-"
                        + "d2d91bb6a8f7c9f4a640695b94efe9443144b9b0a3b72016681ad6b9881efb6c"
                        + ".authority");
        shouldEqual(MagnonceAuthorityStateBasename.parse(authority, closed.value()), closed);

        String exactClosedValue = closed.value();
        shouldEqual(closed.close(null) == closed, true);
        shouldEqual(closed.close(closureToken) == closed, true);
        shouldEqual(closed.close(TOKEN) == closed, true);
        shouldEqual(closed.value(), exactClosedValue);

        assertInvalid(() -> open.close(TOKEN));
        assertInvalid(() -> open.close(null));
        assertInvalid(() -> open.close(
                UUID.fromString("523e4567-e89b-52d3-a456-426614174004")));
        assertInvalid(() -> open.close(
                UUID.fromString("523e4567-e89b-42d3-7456-426614174004")));
    }

    private void assertNonce(
            MagnonceAuthorityStateBasename.Reservation reservation, byte[] expectedNonce) {
        shouldEqual(Arrays.equals(reservation.nonce(), expectedNonce), true);
    }

    private void assertReservationPrevented(Runnable operation) {
        try {
            operation.run();
            throw new AssertionError("Expected CLOSED authority state to prevent reservation");
        } catch (IllegalArgumentException | IllegalStateException expected) {
            shouldEqual(true, true);
        }
    }

    private void assertRoundTrip(
            MagnonceAuthority authority, State state, long nextCounter, String expectedValue) {
        MagnonceAuthorityStateBasename basename =
                new MagnonceAuthorityStateBasename(authority, state, nextCounter, TOKEN);
        shouldEqual(basename.value(), expectedValue);
        shouldEqual(MagnonceAuthorityStateBasename.parse(authority, expectedValue), basename);
    }

    private MagnonceAuthority canonicalAuthority() {
        return new MagnonceAuthority(
                new KeyHandle("key-e\u0301"),
                new NonceFixedField(new byte[] {0, 1, 2, 3, 4, 5, 6, (byte) 255}));
    }

    private void assertNoPackageLevelState() {
        try {
            Class.forName("com.magrathea.trustengine.kms.encryption.State");
            throw new AssertionError("State must remain nested in the authority-state basename");
        } catch (ClassNotFoundException expected) {
            shouldEqual(true, true);
        }
    }

    private void assertExhausted(Runnable operation) {
        try {
            operation.run();
            throw new AssertionError("Expected terminal MAGNONCE exhaustion");
        } catch (RuntimeException exhaustion) {
            shouldEqual(
                    exhaustion.getClass().getName(),
                    "com.magrathea.trustengine.kms.encryption.EncryptionNonceExhaustedException");
            shouldEqual(readCode(exhaustion), "ENCRYPTION_NONCE_EXHAUSTED");
            shouldEqual(exhaustion.getMessage(), "No encryption nonce reservations remain");
        }
    }

    private void assertInvalid(Runnable operation) {
        try {
            operation.run();
            throw new AssertionError("Expected an invalid MAGNONCE authority-state basename");
        } catch (IllegalArgumentException invalidBasename) {
            shouldEqual(
                    invalidBasename.getClass().getName(),
                    "com.magrathea.trustengine.kms.encryption."
                            + "InvalidMagnonceAuthorityStateBasenameException");
            shouldEqual(readCode(invalidBasename), "INVALID_MAGNONCE_AUTHORITY_STATE_BASENAME");
            shouldEqual(
                    invalidBasename.getMessage(),
                    "MAGNONCE authority-state basename is invalid");
            shouldEqual(invalidBasename.getMessage().contains("magnonce-v1"), false);
            shouldEqual(invalidBasename.getMessage().contains("123e4567"), false);
        }
    }

    private String readCode(RuntimeException failure) {
        try {
            return (String) failure.getClass().getMethod("code").invoke(failure);
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException cause) {
            throw new AssertionError("Expected a stable typed MAGNONCE failure", cause);
        }
    }
}
