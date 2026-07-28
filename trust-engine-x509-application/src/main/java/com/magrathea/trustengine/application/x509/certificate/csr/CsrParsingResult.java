package com.magrathea.trustengine.application.x509.certificate.csr;

import com.magrathea.trustengine.x509.certificate.csr.CertificateSigningRequest;
import com.magrathea.trustengine.x509.certificate.csr.CsrError;

/**
 * Sealed result type for CSR parsing operations.
 *
 * <p>Traceability: UC-X509-CSR-PARSE; feature
 * {@code features/x509/csr-handling.feature}; ARC42 requirements appendix,
 * REQ-X509-CSR-PARSE-001.
 */
public sealed interface CsrParsingResult {

    /**
     * Successful parsing of a CSR.
     *
     * @param certificateSigningRequest the parsed certificate signing request
     */
    record Success(CertificateSigningRequest certificateSigningRequest) implements CsrParsingResult {}

    /**
     * CSR parsing failed.
     *
     * @param error details of the parsing failure
     */
    record Failure(CsrError error) implements CsrParsingResult {}
}
