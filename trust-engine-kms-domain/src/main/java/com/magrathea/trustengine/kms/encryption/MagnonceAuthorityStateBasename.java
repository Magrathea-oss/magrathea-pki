package com.magrathea.trustengine.kms.encryption;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public record MagnonceAuthorityStateBasename(
        NonceAuthority authority, State state, long nextCounter, UUID token) {
    private static final byte[] CHECKSUM_DOMAIN =
            "MAGNONCE-STATE-NAME-V1".getBytes(StandardCharsets.US_ASCII);
    private static final Pattern CANONICAL_VALUE = Pattern.compile(
            "magnonce-v1-(OPEN|CLOSED)-([0-9]{10})-"
                    + "([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-"
                    + "[0-9a-f]{12})-([0-9a-f]{64})\\.authority");
    private static final long TERMINAL_COUNTER = 4_294_967_296L;

    public MagnonceAuthorityStateBasename {
        if (authority == null
                || state == null
                || token == null
                || token.version() != 4
                || token.variant() != 2
                || nextCounter < 0
                || nextCounter > maximumCounter(state)) {
            throw new InvalidMagnonceAuthorityStateBasenameException();
        }
    }

    public String value() {
        return String.format(
                Locale.ROOT,
                "magnonce-v1-%s-%010d-%s-%s.authority",
                state,
                nextCounter,
                token,
                checksum());
    }

    public static MagnonceAuthorityStateBasename parse(
            NonceAuthority authority, String value) {
        if (authority == null || value == null) {
            throw new InvalidMagnonceAuthorityStateBasenameException();
        }

        Matcher fields = CANONICAL_VALUE.matcher(value);
        if (!fields.matches()) {
            throw new InvalidMagnonceAuthorityStateBasenameException();
        }

        try {
            MagnonceAuthorityStateBasename parsed = new MagnonceAuthorityStateBasename(
                    authority,
                    State.valueOf(fields.group(1)),
                    Long.parseLong(fields.group(2)),
                    UUID.fromString(fields.group(3)));
            if (!parsed.value().equals(value)) {
                throw new InvalidMagnonceAuthorityStateBasenameException();
            }
            return parsed;
        } catch (IllegalArgumentException invalidValue) {
            if (invalidValue instanceof InvalidMagnonceAuthorityStateBasenameException typed) {
                throw typed;
            }
            throw new InvalidMagnonceAuthorityStateBasenameException();
        }
    }

    public MagnonceAuthorityStateBasename close(UUID successorToken) {
        if (state == State.CLOSED) {
            return this;
        }
        if (successorToken == null
                || successorToken.equals(token)
                || successorToken.version() != 4
                || successorToken.variant() != 2) {
            throw new InvalidMagnonceAuthorityStateBasenameException();
        }
        return new MagnonceAuthorityStateBasename(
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
            throw new InvalidMagnonceAuthorityStateBasenameException();
        }

        NonceHighWater.Reservation nonceReservation =
                new NonceHighWater(nextCounter).reserve(authority.fixedField());
        long successorCounter = nonceReservation.nextHighWater().value();
        State successorState = successorCounter == TERMINAL_COUNTER
                ? State.CLOSED
                : State.OPEN;
        MagnonceAuthorityStateBasename successor = new MagnonceAuthorityStateBasename(
                authority, successorState, successorCounter, successorToken);
        return new Reservation(
                nonceReservation.selectedCounter(), nonceReservation.nonce(), successor);
    }

    private static long maximumCounter(State state) {
        return state == State.OPEN ? TERMINAL_COUNTER - 1 : TERMINAL_COUNTER;
    }

    private String checksum() {
        byte[] keyHandleBytes = authority.keyHandle().token().getBytes(StandardCharsets.UTF_8);
        byte[] fixedFieldBytes = authority.fixedField().bytes();
        ByteBuffer authorityContent = ByteBuffer.allocate(
                keyHandleBytes.length + fixedFieldBytes.length)
                .put(keyHandleBytes)
                .put(fixedFieldBytes);
        ByteBuffer dynamicState = ByteBuffer.allocate(1 + Long.BYTES + 2 * Long.BYTES)
                .put((byte) (state == State.OPEN ? 0 : 1))
                .putLong(nextCounter)
                .putLong(token.getMostSignificantBits())
                .putLong(token.getLeastSignificantBits());
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(CHECKSUM_DOMAIN);
            digest.update(authorityContent.array());
            return HexFormat.of().formatHex(digest.digest(dynamicState.array()));
        } catch (NoSuchAlgorithmException unavailableSha256) {
            throw new IllegalStateException("SHA-256 is unavailable", unavailableSha256);
        }
    }

    public static final class Reservation {
        private final long selectedCounter;
        private final byte[] nonce;
        private final MagnonceAuthorityStateBasename successor;

        private Reservation(
                long selectedCounter,
                byte[] nonce,
                MagnonceAuthorityStateBasename successor) {
            this.selectedCounter = selectedCounter;
            this.nonce = nonce.clone();
            this.successor = successor;
        }

        public long selectedCounter() {
            return selectedCounter;
        }

        public byte[] nonce() {
            return nonce.clone();
        }

        public MagnonceAuthorityStateBasename successor() {
            return successor;
        }

        @Override
        public boolean equals(Object candidate) {
            return this == candidate
                    || candidate instanceof Reservation other
                    && selectedCounter == other.selectedCounter
                    && Arrays.equals(nonce, other.nonce)
                    && successor.equals(other.successor);
        }

        @Override
        public int hashCode() {
            int result = Long.hashCode(selectedCounter);
            result = 31 * result + Arrays.hashCode(nonce);
            return 31 * result + successor.hashCode();
        }
    }

    public enum State {
        OPEN,
        CLOSED
    }
}
