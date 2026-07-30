package com.magrathea.trustengine.infrastructure.kms.signing.cipher;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Set;

/**
 * Generates unique nonces for signing-result journal frames.
 */
public final class FrameNonce {
    private final SecureRandom secureRandom;

    public FrameNonce(SecureRandom secureRandom) {
        this.secureRandom = secureRandom;
    }

    /**
     * Generates a unique nonce that is not in the existing set.
     */
    public byte[] uniqueNonce(Set<String> existingNonces) {
        byte[] nonce = new byte[FrameConstants.GCM_NONCE_BYTES];
        do {
            secureRandom.nextBytes(nonce);
        } while (existingNonces.contains(HexFormat.of().formatHex(nonce)));
        return nonce;
    }
}
