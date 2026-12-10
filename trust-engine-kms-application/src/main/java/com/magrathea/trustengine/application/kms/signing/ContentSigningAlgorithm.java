package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.application.kms.signing.profile.ContentProfileException;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import java.util.Arrays;
import java.util.Optional;

/** Provider-neutral content-signing algorithms exposed by the KMS application boundary. */
public enum ContentSigningAlgorithm {
    SHA_256_WITH_ECDSA("SHA_256_WITH_ECDSA", null),
    ML_DSA_44("ML_DSA_44", KmsKeyAlgorithm.ML_DSA_44),
    ML_DSA_65("ML_DSA_65", KmsKeyAlgorithm.ML_DSA_65),
    ML_DSA_87("ML_DSA_87", KmsKeyAlgorithm.ML_DSA_87),
    SLH_DSA_SHA2_128S("SLH_DSA_SHA2_128S", KmsKeyAlgorithm.SLH_DSA_SHA2_128S),
    SLH_DSA_SHA2_128F("SLH_DSA_SHA2_128F", KmsKeyAlgorithm.SLH_DSA_SHA2_128F),
    SLH_DSA_SHA2_192S("SLH_DSA_SHA2_192S", KmsKeyAlgorithm.SLH_DSA_SHA2_192S),
    SLH_DSA_SHA2_192F("SLH_DSA_SHA2_192F", KmsKeyAlgorithm.SLH_DSA_SHA2_192F),
    SLH_DSA_SHA2_256S("SLH_DSA_SHA2_256S", KmsKeyAlgorithm.SLH_DSA_SHA2_256S),
    SLH_DSA_SHA2_256F("SLH_DSA_SHA2_256F", KmsKeyAlgorithm.SLH_DSA_SHA2_256F),
    SLH_DSA_SHAKE_128S("SLH_DSA_SHAKE_128S", KmsKeyAlgorithm.SLH_DSA_SHAKE_128S),
    SLH_DSA_SHAKE_128F("SLH_DSA_SHAKE_128F", KmsKeyAlgorithm.SLH_DSA_SHAKE_128F),
    SLH_DSA_SHAKE_192S("SLH_DSA_SHAKE_192S", KmsKeyAlgorithm.SLH_DSA_SHAKE_192S),
    SLH_DSA_SHAKE_192F("SLH_DSA_SHAKE_192F", KmsKeyAlgorithm.SLH_DSA_SHAKE_192F),
    SLH_DSA_SHAKE_256S("SLH_DSA_SHAKE_256S", KmsKeyAlgorithm.SLH_DSA_SHAKE_256S),
    SLH_DSA_SHAKE_256F("SLH_DSA_SHAKE_256F", KmsKeyAlgorithm.SLH_DSA_SHAKE_256F);

    private final String wireToken;

    private final KmsKeyAlgorithm exactKeyAlgorithm;

    ContentSigningAlgorithm(String wireToken, KmsKeyAlgorithm exactKeyAlgorithm) {
        this.wireToken = wireToken;
        this.exactKeyAlgorithm = exactKeyAlgorithm;
    }

    public static Optional<ContentSigningAlgorithm> findByWireToken(String token) {
        return Arrays.stream(values()).filter(algorithm -> algorithm.wireToken.equals(token)).findFirst();
    }

    public Optional<KmsKeyAlgorithm> exactKeyAlgorithm() {
        return Optional.ofNullable(exactKeyAlgorithm);
    }

    void requireCompatibleKey(KmsKeyAlgorithm keyAlgorithm) {
        boolean compatible = exactKeyAlgorithm == null
                ? switch (keyAlgorithm) {
                    case EC_P256, EC_P384, EC_P521 -> true;
                    default -> false;
                } : keyAlgorithm == exactKeyAlgorithm;
        if (!compatible) {
            throw new ContentProfileException(ContentProfileException.Reason.INCOMPATIBLE_KEY);
        }
    }
}
