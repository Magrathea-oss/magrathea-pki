package com.magrathea.trustengine.application.x509.certificate.issuance;

import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.SignContentUseCase;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.x509.certificate.issuance.SigningService;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.util.Objects;

/**
 * Adapter that implements the domain {@link SigningService} by delegating to the
 * KMS {@link SignContentUseCase}.
 *
 * <p>Traceability: UC-X509-CERT-ISSUANCE; feature
 * {@code features/x509/certificate-issuance.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-ISSUANCE-006.
 */
public final class IssuanceSigningServiceAdapter implements SigningService {
    private final SignContentUseCase signContentUseCase;

    public IssuanceSigningServiceAdapter(SignContentUseCase signContentUseCase) {
        this.signContentUseCase = Objects.requireNonNull(signContentUseCase, "signContentUseCase must not be null");
    }

    @Override
    public byte[] sign(SigningKeyReference keyReference, byte[] tbsCertDer, String algorithm) {
        Objects.requireNonNull(keyReference, "keyReference must not be null");
        KeyHandle keyHandle = new KeyHandle(keyReference.value());
        Objects.requireNonNull(tbsCertDer, "tbsCertDer must not be null");
        Objects.requireNonNull(algorithm, "algorithm must not be null");

        ContentSigningAlgorithm signingAlgorithm = mapToContentSigningAlgorithm(algorithm);
        return signContentUseCase.signContent(keyHandle, signingAlgorithm, tbsCertDer);
    }

    private static ContentSigningAlgorithm mapToContentSigningAlgorithm(String algorithm) {
        return switch (algorithm) {
            case "SHA-256-with-ECDSA" -> ContentSigningAlgorithm.SHA_256_WITH_ECDSA;
            default -> throw new IllegalArgumentException("Unsupported signing algorithm: " + algorithm);
        };
    }
}
