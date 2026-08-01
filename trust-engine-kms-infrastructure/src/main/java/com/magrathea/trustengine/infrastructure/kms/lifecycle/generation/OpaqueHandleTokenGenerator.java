package com.magrathea.trustengine.infrastructure.kms.lifecycle.generation;

/**
 * Supplies opaque key-handle tokens at the custody publication boundary.
 *
 * <p>Production wiring uses the adapter's 128-bit CSPRNG-backed default. Alternate generators are
 * intended for deterministic acceptance validation of publication behavior.</p>
 */
@FunctionalInterface
public interface OpaqueHandleTokenGenerator {
    String nextToken();
}
