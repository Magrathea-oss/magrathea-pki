package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.revocation.OcspRequest;
import com.magrathea.trustengine.x509.certificate.revocation.OcspResponse;
import com.magrathea.trustengine.x509.certificate.revocation.OcspService;
import com.magrathea.trustengine.x509.certificate.revocation.OcspService.SigningFunction;

import java.util.Objects;

/**
 * Use case that orchestrates certificate status checking by delegating to the domain
 * {@link OcspService}.
 *
 * <p>Traceability: UC-X509-OCSP-STATUS; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * REQ-X509-REVOCATION-OCSP-001.
 */
public final class CheckCertificateStatusUseCase implements OcspResponsePort {

    private final OcspService ocspService;
    private final SigningFunction signingFunction;

    public CheckCertificateStatusUseCase(
            OcspService ocspService,
            SigningFunction signingFunction) {
        this.ocspService = Objects.requireNonNull(ocspService, "ocspService must not be null");
        this.signingFunction = Objects.requireNonNull(signingFunction, "signingFunction must not be null");
    }

    @Override
    public CheckStatusResult checkStatus(CheckStatusCommand command) {
        Objects.requireNonNull(command, "command must not be null");

        // Build OCSP request from command
        OcspRequest request = new OcspRequest(command.serialNumber());

        // Delegate to the domain service — it looks up the status and builds the response
        OcspResponse response = ocspService.determineStatus(request, signingFunction);

        // The domain service always produces a response (even for unknown certificates)
        return new CheckStatusResult.Success(response);
    }
}
