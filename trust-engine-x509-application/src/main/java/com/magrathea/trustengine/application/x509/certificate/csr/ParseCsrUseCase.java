package com.magrathea.trustengine.application.x509.certificate.csr;

import com.magrathea.trustengine.x509.certificate.csr.CertificateSigningRequest;
import com.magrathea.trustengine.x509.certificate.csr.CsrError;
import com.magrathea.trustengine.x509.certificate.csr.CsrParser;
import com.magrathea.trustengine.x509.certificate.csr.CsrParsingRequest;
import java.util.Objects;

/**
 * Use case that orchestrates CSR parsing by delegating to the domain
 * {@link CsrParser}.
 *
 * <p>Traceability: UC-X509-CSR-PARSE; feature
 * {@code features/x509/csr-handling.feature}; ARC42 requirements appendix,
 * REQ-X509-CSR-PARSE-001.
 */
public final class ParseCsrUseCase implements CsrParsingPort {

    @Override
    public CsrParsingResult parse(ParseCsrCommand command) {
        Objects.requireNonNull(command, "command must not be null");

        try {
            CsrParsingRequest request = new CsrParsingRequest(command.rawBytes());
            CertificateSigningRequest csr = CsrParser.parse(request);
            return new CsrParsingResult.Success(csr);
        } catch (CsrError e) {
            return new CsrParsingResult.Failure(e);
        }
    }
}
