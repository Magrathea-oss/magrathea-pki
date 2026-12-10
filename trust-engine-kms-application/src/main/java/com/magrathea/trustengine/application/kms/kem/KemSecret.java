package com.magrathea.trustengine.application.kms.kem;

import java.util.Arrays;

/** Short-lived shared secret. The caller owns and clears any exported copy. */
public final class KemSecret implements AutoCloseable {
    private final byte[] value;
    private boolean closed;

    public KemSecret(byte[] value) {
        if (value.length != 32) throw new IllegalArgumentException("ML-KEM must produce a 32-byte shared secret");
        this.value = value.clone();
    }

    public synchronized byte[] copy() {
        if (closed) throw new IllegalStateException("Shared secret is closed");
        return value.clone();
    }

    @Override
    public synchronized void close() {
        Arrays.fill(value, (byte) 0);
        closed = true;
    }
}
