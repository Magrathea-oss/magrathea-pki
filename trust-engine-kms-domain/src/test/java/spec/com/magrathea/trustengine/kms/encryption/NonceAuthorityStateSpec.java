package spec.com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.encryption.NonceAuthority;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityState;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityState.State;
import com.magrathea.trustengine.kms.encryption.NonceFixedField;
import com.magrathea.trustengine.kms.key.KeyHandle;

import java.lang.reflect.InvocationTargetException;
import java.util.UUID;

public class NonceAuthorityStateSpec extends NonceAuthorityStateSpecSupport {
    private static final UUID TOKEN = UUID.fromString("123e4567-e89b-42d3-a456-426614174000");

    /**
     * Accepted ADR 0013; REQ-KMS-ENCRYPTION-005 cases 01, 18, 19, 22, 23, and 34 —
     * features/kms/key-encryption.feature.
     */
    public void it_preserves_nonce_authority_state_invariants() {
        NonceAuthority authority = canonicalAuthority();

        shouldBeARecord();
        beConstructedWith(authority, State.OPEN, 0L, TOKEN);
        authority().shouldReturn(authority);
        state().shouldReturn(State.OPEN);
        nextCounter().shouldReturn(0L);
        token().shouldReturn(TOKEN);

        assertInvalid(() -> new NonceAuthorityState(null, State.OPEN, 0L, TOKEN));
        assertInvalid(() -> new NonceAuthorityState(authority, null, 0L, TOKEN));
        assertInvalid(() -> new NonceAuthorityState(authority, State.OPEN, -1L, TOKEN));
        assertInvalid(() -> new NonceAuthorityState(authority, State.OPEN, 4_294_967_296L, TOKEN));
        assertInvalid(() -> new NonceAuthorityState(authority, State.CLOSED, -1L, TOKEN));
        assertInvalid(() -> new NonceAuthorityState(authority, State.CLOSED, 4_294_967_297L, TOKEN));
        assertInvalid(() -> new NonceAuthorityState(authority, State.OPEN, 0L, null));
        assertInvalid(() -> new NonceAuthorityState(
                authority,
                State.OPEN,
                0L,
                UUID.fromString("123e4567-e89b-52d3-a456-426614174000")));
        assertInvalid(() -> new NonceAuthorityState(
                authority,
                State.OPEN,
                0L,
                UUID.fromString("123e4567-e89b-42d3-7456-426614174000")));
    }

    /**
     * Accepted ADR 0013; REQ-KMS-ENCRYPTION-005 cases 04, 05, and 18 —
     * features/kms/key-encryption.feature.
     */
    public void it_reserves_the_current_open_counter_into_a_nonce_and_successor() {
        NonceAuthority authority = canonicalAuthority();
        NonceAuthorityState initial = new NonceAuthorityState(authority, State.OPEN, 0L, TOKEN);
        UUID firstSuccessorToken = UUID.fromString("223e4567-e89b-42d3-a456-426614174001");

        NonceAuthorityState.Reservation first = initial.reserve(firstSuccessorToken);
        shouldEqual(first.selectedCounter(), 0L);
        assertNonce(first, 0x00010203040506FFL, 0L);
        shouldEqual(first.successor().authority(), authority);
        shouldEqual(first.successor().state(), State.OPEN);
        shouldEqual(first.successor().nextCounter(), 1L);
        shouldEqual(first.successor().token(), firstSuccessorToken);

        shouldEqual(first.fixedField().value(), 0x00010203040506FFL);
        NonceAuthorityState.Reservation equalFirst = initial.reserve(firstSuccessorToken);
        shouldEqual(first, equalFirst);
        shouldEqual(first.hashCode(), equalFirst.hashCode());

        UUID bigEndianSuccessorToken = UUID.fromString("323e4567-e89b-42d3-a456-426614174002");
        NonceAuthorityState.Reservation bigEndian = new NonceAuthorityState(
                authority, State.OPEN, 16_909_060L, TOKEN).reserve(bigEndianSuccessorToken);
        shouldEqual(bigEndian.selectedCounter(), 16_909_060L);
        assertNonce(bigEndian, 0x00010203040506FFL, 16_909_060L);
        shouldEqual(bigEndian.successor().nextCounter(), 16_909_061L);

        UUID finalSuccessorToken = UUID.fromString("423e4567-e89b-42d3-a456-426614174003");
        NonceAuthorityState.Reservation last = new NonceAuthorityState(
                authority, State.OPEN, 4_294_967_295L, TOKEN).reserve(finalSuccessorToken);
        shouldEqual(last.selectedCounter(), 4_294_967_295L);
        assertNonce(last, 0x00010203040506FFL, 4_294_967_295L);
        shouldEqual(last.successor().state(), State.CLOSED);
        shouldEqual(last.successor().nextCounter(), 4_294_967_296L);
        shouldEqual(last.successor().token(), finalSuccessorToken);

        assertInvalid(() -> initial.reserve(TOKEN));
        assertInvalid(() -> initial.reserve(null));
        assertInvalid(() -> initial.reserve(
                UUID.fromString("223e4567-e89b-52d3-a456-426614174001")));
        assertInvalid(() -> initial.reserve(
                UUID.fromString("223e4567-e89b-42d3-7456-426614174001")));
        assertInvalid(() -> new NonceAuthorityState(authority, State.CLOSED, 7L, TOKEN)
                .reserve(firstSuccessorToken));
    }

    /**
     * Accepted ADR 0013; REQ-KMS-ENCRYPTION-005 cases 19 and 33 —
     * features/kms/key-encryption.feature.
     */
    public void it_distinguishes_terminal_exhaustion_from_lifecycle_closed_allocation() {
        NonceAuthority authority = canonicalAuthority();
        NonceAuthorityState terminal = new NonceAuthorityState(
                authority, State.CLOSED, 4_294_967_296L, TOKEN);

        assertExhausted(() -> terminal.reserve(null));
        shouldEqual(terminal.state(), State.CLOSED);
        shouldEqual(terminal.nextCounter(), 4_294_967_296L);

        NonceAuthorityState lifecycleClosed = new NonceAuthorityState(
                authority, State.CLOSED, 7L, TOKEN);
        assertInvalid(() -> lifecycleClosed.reserve(
                UUID.fromString("623e4567-e89b-42d3-a456-426614174005")));
        shouldEqual(lifecycleClosed.state(), State.CLOSED);
        shouldEqual(lifecycleClosed.nextCounter(), 7L);
        shouldEqual(lifecycleClosed.token(), TOKEN);
    }

    /**
     * Accepted ADR 0013; REQ-KMS-ENCRYPTION-005 cases 30, 31, 32, and 34 —
     * features/kms/key-encryption.feature.
     */
    public void it_closes_admission_without_consuming_a_counter_and_keeps_closed_state_unchanged() {
        NonceAuthority authority = canonicalAuthority();
        NonceAuthorityState open = new NonceAuthorityState(
                authority, State.OPEN, 16_909_060L, TOKEN);
        UUID closureToken = UUID.fromString("523e4567-e89b-42d3-a456-426614174004");

        NonceAuthorityState closed = open.close(closureToken);
        shouldEqual(closed.authority(), authority);
        shouldEqual(closed.state(), State.CLOSED);
        shouldEqual(closed.nextCounter(), 16_909_060L);
        shouldEqual(closed.token(), closureToken);
        shouldEqual(closed.close(null) == closed, true);
        shouldEqual(closed.close(closureToken) == closed, true);
        shouldEqual(closed.close(TOKEN) == closed, true);

        assertInvalid(() -> open.close(TOKEN));
        assertInvalid(() -> open.close(null));
        assertInvalid(() -> open.close(
                UUID.fromString("523e4567-e89b-52d3-a456-426614174004")));
        assertInvalid(() -> open.close(
                UUID.fromString("523e4567-e89b-42d3-7456-426614174004")));
    }

    private void assertNonce(
            NonceAuthorityState.Reservation reservation,
            long expectedFixedField,
            long expectedCounter) {
        shouldEqual(reservation.fixedField().value(), expectedFixedField);
        shouldEqual(reservation.selectedCounter(), expectedCounter);
    }

    private NonceAuthority canonicalAuthority() {
        return new NonceAuthority(
                new KeyHandle("key-e\u0301"),
                new NonceFixedField(0x00010203040506FFL));
    }

    private void assertExhausted(Runnable operation) {
        try {
            operation.run();
            throw new AssertionError("Expected terminal nonce exhaustion");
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
            throw new AssertionError("Expected invalid nonce authority state");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "Invalid nonce authority state");
        }
    }

    private String readCode(RuntimeException failure) {
        try {
            return (String) failure.getClass().getMethod("code").invoke(failure);
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException cause) {
            throw new AssertionError("Expected a stable typed failure", cause);
        }
    }
}
