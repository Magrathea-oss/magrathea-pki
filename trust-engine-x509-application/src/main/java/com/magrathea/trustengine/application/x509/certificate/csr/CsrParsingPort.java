package com.magrathea.trustengine.application.x509.certificate.csr;

/**
 * Inbound port for CSR parsing.
 *
 * <p>Traceability: UC-X509-CSR-PARSE; feature
 * {@code features/x509/csr-handling.feature}; ARC42 requirements appendix,
 * REQ-X509-CSR-PARSE-001.
 */
public interface CsrParsingPort {

    /**
     * Parse a PKCS#10 CSR from raw PEM or DER bytes.
     *
     * @param command the parse command containing raw bytes
     * @return the parsing result, either a parsed CSR or a failure error
     */
    CsrParsingResult parse(ParseCsrCommand command);
}
