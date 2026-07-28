package com.magrathea.trustengine.application.x509.certificate.csr;

import com.magrathea.trustengine.x509.certificate.csr.CsrError;
import com.magrathea.trustengine.x509.certificate.csr.CsrValidationRequest;
import com.magrathea.trustengine.x509.certificate.csr.CsrValidator;
import java.util.Objects;

/**
 * Use case that orchestrates CSR signature validation by delegating to the domain
 * {@link CsrValidator}.
 *
 * <p>Traceability: UC-X509-CSR-VALIDATE; feature
 * {@code features/x509/csr-handling.feature}; ARC42 requirements appendix,
 * REQ-X509-CSR-VALIDATE-001.
 */
public final class ValidateCsrUseCase implements CsrValidationPort {

    @Override
    public CsrValidationResult validate(ValidateCsrCommand command) {
        Objects.requireNonNull(command, "command must not be null");

        try {
            CsrValidationRequest request = new CsrValidationRequest(
                    command.csr(), command.expectedAlgorithm());
            CsrValidator.validate(request);
            return new CsrValidationResult.Success();
        } catch (CsrError e) {
            return new CsrValidationResult.Failure(e);
        }
    }
}
