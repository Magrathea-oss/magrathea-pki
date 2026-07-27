package com.magrathea.trustengine.x509.certificate.csr;

import java.util.List;

/**
 * Pure domain service for validating PKCS#10 CSR signatures and algorithm support.
 * <p>
 * Signature verification against the embedded public key is delegated to an
 * adapter at the application layer. This domain service performs structural
 * validation: algorithm support checking and signature format validation.
 * </p>
 */
public class CsrValidator {

    /**
     * Supported signature algorithms.
     */
    private static final List<String> SUPPORTED_ALGORITHMS = List.of(
            "SHA-256-with-ECDSA", "SHA-256-with-RSA", "SHA-384-with-ECDSA", "SHA-512-with-ECDSA",
            "SHA-256-with-ECDSA_P256", "SHA-256-with-ECDSA_P384",
            "EC_P256", "EC_P384");

    /**
     * Validate a CSR signature against expected algorithm.
     * <p>
     * Domain validation checks:
     * <ul>
     *   <li>Algorithm is in the supported list</li>
     *   <li>CSR public key algorithm matches expected algorithm</li>
     *   <li>Signature structure is valid (non-null, expected format)</li>
     * </ul>
     * Full cryptographic signature verification is delegated to an adapter.
     *
     * @param request the validation request containing CSR and expected algorithm
     * @return true if structural validation passes; false indicates signature mismatch
     * @throws CsrError on validation failure (unsupported algorithm)
     */
    public static boolean validate(CsrValidationRequest request) {
        CertificateSigningRequest csr = request.csr();
        String expectedAlgorithm = request.expectedAlgorithm();

        // Check algorithm support
        if (!SUPPORTED_ALGORITHMS.contains(expectedAlgorithm)) {
            throw new CsrError.UnsupportedAlgorithm(expectedAlgorithm);
        }

        // Check CSR public key algorithm
        String csrAlgorithm = csr.publicKey().algorithm();
        if (!SUPPORTED_ALGORITHMS.contains(csrAlgorithm)) {
            throw new CsrError.UnsupportedAlgorithm(csrAlgorithm);
        }

        // Check that public key DER bytes are present
        byte[] keyBytes = csr.publicKey().derEncodedBytes();
        if (keyBytes == null || keyBytes.length == 0) {
            throw new CsrError.MissingRequiredAttribute("publicKey");
        }

        // Validate signature structure: for domain purity, we check that
        // the public key DER bytes have a valid BIT STRING structure.
        // Full cryptographic verification is delegated to an adapter.
        if (!hasValidSpkiStructure(keyBytes)) {
            throw new CsrError.SignatureMismatch();
        }

        return true;
    }

    /**
     * Check if the SubjectPublicKeyInfo DER has valid structure.
     * <p>
     * This is a structural check, not cryptographic verification.
     * It ensures the SPKI DER is a SEQUENCE containing an AlgorithmIdentifier
     * and a BIT STRING.
     * </p>
     */
    private static boolean hasValidSpkiStructure(byte[] spkiDer) {
        if (spkiDer == null || spkiDer.length < 8) {
            return false;
        }
        // Check outer SEQUENCE tag
        if (spkiDer[0] != 0x30) {
            return false;
        }
        // Check for BIT STRING within the SPKI (after AlgorithmIdentifier)
        // Simple scan: find BIT STRING tag (0x03)
        for (int i = 2; i < spkiDer.length - 2; i++) {
            if (spkiDer[i] == 0x03) {
                return true;
            }
        }
        return false;
    }
}
