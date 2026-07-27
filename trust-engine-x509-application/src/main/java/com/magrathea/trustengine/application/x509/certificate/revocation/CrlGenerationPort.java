package com.magrathea.trustengine.application.x509.certificate.revocation;

/**
 * Inbound port for Certificate Revocation List (CRL) generation.
 *
 * <p>Traceability: UC-X509-CRL-GENERATION; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * REQ-X509-REVOCATION-CRL-001.
 */
public interface CrlGenerationPort {

    /**
     * Generate a CRL from the given command containing CA identity and revocation records.
     *
     * @param command the CRL generation command
     * @return the generation result, either a CRL or a CRL generation error
     */
    GenerateCrlResult generateCrl(GenerateCrlCommand command);
}
