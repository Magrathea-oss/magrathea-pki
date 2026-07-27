package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.revocation.Crl;
import com.magrathea.trustengine.x509.certificate.revocation.CrlService;
import com.magrathea.trustengine.x509.certificate.revocation.CrlService.SigningFunction;
import com.magrathea.trustengine.x509.certificate.revocation.CrlService.CrlOrError;

import java.util.Objects;

/**
 * Use case that orchestrates CRL generation by delegating to the domain
 * {@link CrlService}.
 *
 * <p>Traceability: UC-X509-CRL-GENERATION; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * REQ-X509-REVOCATION-CRL-001.
 */
public final class GenerateCrlUseCase implements CrlGenerationPort {

    private final CrlService crlService;
    private final SigningFunction signingFunction;

    public GenerateCrlUseCase(
            CrlService crlService,
            SigningFunction signingFunction) {
        this.crlService = Objects.requireNonNull(crlService, "crlService must not be null");
        this.signingFunction = Objects.requireNonNull(signingFunction, "signingFunction must not be null");
    }

    @Override
    public GenerateCrlResult generateCrl(GenerateCrlCommand command) {
        Objects.requireNonNull(command, "command must not be null");

        // Delegate to the domain service — it loads revocation records from the repository
        CrlOrError domainResult = crlService.generateCrl(command.caIdentity(), signingFunction);

        // Map domain CrlOrError to application GenerateCrlResult
        return switch (domainResult) {
            case CrlOrError.Success s -> new GenerateCrlResult.Success(s.crl());
            case CrlOrError.Failure f -> mapError(f.error());
        };
    }

    private GenerateCrlResult mapError(com.magrathea.trustengine.x509.certificate.revocation.RevocationError domainError) {
        return switch (domainError) {
            case com.magrathea.trustengine.x509.certificate.revocation.RevocationError.CaKeyNotFound e ->
                    new GenerateCrlResult.Failure(new CrlError.CaKeyNotFound());
            case com.magrathea.trustengine.x509.certificate.revocation.RevocationError.CrlScopeViolation e ->
                    new GenerateCrlResult.Failure(
                            new CrlError.CrlScopeViolation(e.caIssuer(), e.certificateIssuer()));
            default ->
                    new GenerateCrlResult.Failure(new CrlError.CaKeyNotFound());
        };
    }
}
