package com.magrathea.trustengine.application.x509.certificate.csr;

import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/** Immutable admitted signature requirements for validating a PKCS#10 proof of possession. */
public record CsrProofProfile(String revision, Suite suite) {
    public CsrProofProfile {
        if (revision == null || !revision.matches("sha256:[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Invalid CSR proof profile revision");
        }
        Objects.requireNonNull(suite, "suite");
    }

    public enum Suite {
        ECDSA_WITH_SHA256("SHA-256-with-ECDSA"),
        ECDSA_WITH_SHA384("SHA-384-with-ECDSA"),
        ECDSA_WITH_SHA512("SHA-512-with-ECDSA"),
        RSA_WITH_SHA256("SHA-256-with-RSA"),
        ML_DSA_44("ML-DSA-44"),
        ML_DSA_65("ML-DSA-65"),
        ML_DSA_87("ML-DSA-87"),
        SLH_DSA_SHA2_128S("SLH-DSA-SHA2-128s"),
        SLH_DSA_SHA2_128F("SLH-DSA-SHA2-128f"),
        SLH_DSA_SHA2_192S("SLH-DSA-SHA2-192s"),
        SLH_DSA_SHA2_192F("SLH-DSA-SHA2-192f"),
        SLH_DSA_SHA2_256S("SLH-DSA-SHA2-256s"),
        SLH_DSA_SHA2_256F("SLH-DSA-SHA2-256f"),
        SLH_DSA_SHAKE_128S("SLH-DSA-SHAKE-128s"),
        SLH_DSA_SHAKE_128F("SLH-DSA-SHAKE-128f"),
        SLH_DSA_SHAKE_192S("SLH-DSA-SHAKE-192s"),
        SLH_DSA_SHAKE_192F("SLH-DSA-SHAKE-192f"),
        SLH_DSA_SHAKE_256S("SLH-DSA-SHAKE-256s"),
        SLH_DSA_SHAKE_256F("SLH-DSA-SHAKE-256f");

        private final String wireToken;

        Suite(String wireToken) {
            this.wireToken = wireToken;
        }

        public static Optional<Suite> fromWireToken(String token) {
            return Arrays.stream(values()).filter(suite -> suite.wireToken.equals(token)).findFirst();
        }
    }
}
