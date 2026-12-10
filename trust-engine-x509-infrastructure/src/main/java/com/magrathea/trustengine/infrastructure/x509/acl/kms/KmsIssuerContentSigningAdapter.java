package com.magrathea.trustengine.infrastructure.x509.acl.kms;

import com.magrathea.trustengine.application.kms.key.KeyHandleAdmissionException;
import com.magrathea.trustengine.application.kms.key.KeyHandleAdmissionPort;
import com.magrathea.trustengine.application.kms.lifecycle.KeyNotUsableException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUsageDeniedException;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.SignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.profile.ContentProfileException;
import com.magrathea.trustengine.application.x509.certificate.issuance.IssuerContentSigningPort;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.util.Objects;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;

/** PKI-owned translation between the issuer suite and Key Management's signing boundary. */
public final class KmsIssuerContentSigningAdapter implements IssuerContentSigningPort {
    private final KeyHandleAdmissionPort keyHandles;
    private final SignContentUseCase signing;
    private final Scheduler custodyWorker;

    public KmsIssuerContentSigningAdapter(KeyHandleAdmissionPort keyHandles, SignContentUseCase signing,
            Scheduler custodyWorker) {
        this.keyHandles = Objects.requireNonNull(keyHandles, "keyHandles");
        this.signing = Objects.requireNonNull(signing, "signing");
        this.custodyWorker = Objects.requireNonNull(custodyWorker, "custodyWorker");
    }

    @Override
    public Mono<byte[]> sign(SigningKeyReference keyReference, byte[] tbsDer, IssuerSignatureSuite suite) {
        return signMapped(keyReference, tbsDer, suite, null);
    }

    @Override
    public Mono<byte[]> signBound(SigningKeyReference keyReference, byte[] tbsDer, IssuerSignatureSuite suite,
            byte[] expectedPublicKeyInfo) {
        return signMapped(keyReference, tbsDer, suite, expectedPublicKeyInfo.clone());
    }

    private Mono<byte[]> signMapped(SigningKeyReference keyReference, byte[] tbsDer, IssuerSignatureSuite suite,
            byte[] expectedPublicKeyInfo) {
        var algorithm = switch (suite) {
            case ECDSA_WITH_SHA256 -> ContentSigningAlgorithm.SHA_256_WITH_ECDSA;
            case ML_DSA_44 -> ContentSigningAlgorithm.ML_DSA_44;
            case ML_DSA_65 -> ContentSigningAlgorithm.ML_DSA_65;
            case ML_DSA_87 -> ContentSigningAlgorithm.ML_DSA_87;
            case SLH_DSA_SHA2_128S -> ContentSigningAlgorithm.SLH_DSA_SHA2_128S;
            case SLH_DSA_SHA2_128F -> ContentSigningAlgorithm.SLH_DSA_SHA2_128F;
            case SLH_DSA_SHA2_192S -> ContentSigningAlgorithm.SLH_DSA_SHA2_192S;
            case SLH_DSA_SHA2_192F -> ContentSigningAlgorithm.SLH_DSA_SHA2_192F;
            case SLH_DSA_SHA2_256S -> ContentSigningAlgorithm.SLH_DSA_SHA2_256S;
            case SLH_DSA_SHA2_256F -> ContentSigningAlgorithm.SLH_DSA_SHA2_256F;
            case SLH_DSA_SHAKE_128S -> ContentSigningAlgorithm.SLH_DSA_SHAKE_128S;
            case SLH_DSA_SHAKE_128F -> ContentSigningAlgorithm.SLH_DSA_SHAKE_128F;
            case SLH_DSA_SHAKE_192S -> ContentSigningAlgorithm.SLH_DSA_SHAKE_192S;
            case SLH_DSA_SHAKE_192F -> ContentSigningAlgorithm.SLH_DSA_SHAKE_192F;
            case SLH_DSA_SHAKE_256S -> ContentSigningAlgorithm.SLH_DSA_SHAKE_256S;
            case SLH_DSA_SHAKE_256F -> ContentSigningAlgorithm.SLH_DSA_SHAKE_256F;
        };
        return Mono.fromCallable(() -> {
            var key = keyHandles.admit(keyReference.value());
            return expectedPublicKeyInfo == null ? signing.signContent(key, algorithm, tbsDer)
                    : signing.signBoundContent(key, algorithm, tbsDer, expectedPublicKeyInfo);
        }).subscribeOn(custodyWorker).onErrorMap(KmsIssuerContentSigningAdapter::translateRefusal);
    }

    private static Throwable translateRefusal(Throwable failure) {
        if (failure instanceof KeyNotUsableException || failure instanceof KeyUsageDeniedException
                || failure instanceof KeyHandleAdmissionException) {
            return new IssuerSigningProfileException(IssuerSigningProfileException.Reason.KEY_UNAVAILABLE, failure);
        }
        if (failure instanceof ContentProfileException profile
                && profile.reason() == ContentProfileException.Reason.INCOMPATIBLE_KEY) {
            return new IssuerSigningProfileException(IssuerSigningProfileException.Reason.INCOMPATIBLE_KEY, failure);
        }
        return failure;
    }
}
