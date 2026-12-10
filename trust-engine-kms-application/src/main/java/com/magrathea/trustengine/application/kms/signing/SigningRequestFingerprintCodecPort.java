package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;

/** Infrastructure boundary for the established fixed-width signing fingerprint representation. */
public interface SigningRequestFingerprintCodecPort {
    byte[] encode(SigningRequestFingerprint fingerprint);

    SigningRequestFingerprint decode(byte[] encoded);
}
