package com.magrathea.trustengine.kms.signing;

/** Immutable 256-bit value used to bind an audited signing request. */
public record SigningRequestFingerprint(
        long word0,
        long word1,
        long word2,
        long word3) {
}
