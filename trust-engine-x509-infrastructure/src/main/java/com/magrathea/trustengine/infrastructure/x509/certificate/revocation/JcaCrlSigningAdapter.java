package com.magrathea.trustengine.infrastructure.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.revocation.CrlService.SigningFunction;

import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Objects;

/**
 * JCA-based adapter that implements {@link SigningFunction} for CRL payload
 * signing using the JDK {@link Signature} API.
 *
 * <p>The adapter signs raw CRL payload bytes produced by the domain
 * {@link CrlService} using the configured private key and signature algorithm.
 *
 * <p>Traceability: UC-X509-CRL-GENERATION; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * REQ-X509-REVOCATION-CRL-001.
 */
public final class JcaCrlSigningAdapter implements SigningFunction {

    private final PrivateKey privateKey;
    private final String algorithm;

    /**
     * Creates a new CRL signing adapter.
     *
     * @param privateKey the private key used to sign CRL payloads
     * @param algorithm  the signature algorithm (e.g., "SHA256withRSA")
     */
    public JcaCrlSigningAdapter(PrivateKey privateKey, String algorithm) {
        this.privateKey = Objects.requireNonNull(privateKey, "privateKey must not be null");
        this.algorithm = Objects.requireNonNull(algorithm, "algorithm must not be null");
    }

    @Override
    public byte[] sign(byte[] data) {
        Objects.requireNonNull(data, "data must not be null");
        try {
            Signature signature = Signature.getInstance(algorithm);
            signature.initSign(privateKey);
            signature.update(data);
            return signature.sign();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(
                    "Unsupported signature algorithm: " + algorithm, e);
        } catch (Exception e) {
            throw new IllegalStateException(
                    "CRL signing failed with algorithm " + algorithm, e);
        }
    }
}
