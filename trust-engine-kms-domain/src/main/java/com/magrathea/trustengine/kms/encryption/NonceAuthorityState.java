package com.magrathea.trustengine.kms.encryption;

import java.util.Objects;
import java.util.UUID;

public record NonceAuthorityState(
        NonceAuthority authority, State state, long nextCounter, UUID token) {
    private static final long TERMINAL_COUNTER = 4_294_967_296L;

    public NonceAuthorityState {
        if (authority == null
                || state == null
                || token == null
                || token.version() != 4
                || token.variant() != 2
                || nextCounter < 0
                || nextCounter > maximumCounter(state)) {
            throw new IllegalArgumentException("Invalid nonce authority state");
        }
    }

    public NonceAuthorityState close(UUID successorToken) {
        if (state == State.CLOSED) {
            return this;
        }
        if (successorToken == null
                || successorToken.equals(token)
                || successorToken.version() != 4
                || successorToken.variant() != 2) {
            throw new IllegalArgumentException("Invalid nonce authority state");
        }
        return new NonceAuthorityState(
                authority, State.CLOSED, nextCounter, successorToken);
    }

    public Reservation reserve(UUID successorToken) {
        if (state == State.CLOSED && nextCounter == TERMINAL_COUNTER) {
            throw new EncryptionNonceExhaustedException();
        }
        if (state != State.OPEN
                || successorToken == null
                || successorToken.equals(token)
                || successorToken.version() != 4
                || successorToken.variant() != 2) {
            throw new IllegalArgumentException("Invalid nonce authority state");
        }

        NonceHighWater.Reservation nonceReservation =
                new NonceHighWater(nextCounter).reserve(authority.fixedField());
        long successorCounter = nonceReservation.nextHighWater().value();
        State successorState = successorCounter == TERMINAL_COUNTER
                ? State.CLOSED
                : State.OPEN;
        NonceAuthorityState successor = new NonceAuthorityState(
                authority, successorState, successorCounter, successorToken);
        return new Reservation(
                nonceReservation.selectedCounter(),
                nonceReservation.fixedField(),
                successor);
    }

    private static long maximumCounter(State state) {
        return state == State.OPEN ? TERMINAL_COUNTER - 1 : TERMINAL_COUNTER;
    }

    public record Reservation(
            long selectedCounter,
            NonceFixedField fixedField,
            NonceAuthorityState successor) {
        public Reservation {
            Objects.requireNonNull(fixedField, "fixedField");
        }
    }

    public enum State {
        OPEN,
        CLOSED
    }
}
