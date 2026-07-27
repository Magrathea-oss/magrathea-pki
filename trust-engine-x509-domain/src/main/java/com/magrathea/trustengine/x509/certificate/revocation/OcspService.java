package com.magrathea.trustengine.x509.certificate.revocation;

import java.util.Optional;

/**
 * Domain service for OCSP (Online Certificate Status Protocol) response generation.
 */
public class OcspService {

    private final CertificateStatusRepository statusRepository;

    public OcspService(CertificateStatusRepository statusRepository) {
        this.statusRepository = statusRepository;
    }

    /**
     * Determine the certificate status and build an OCSP response.
     *
     * @param request        the OCSP request
     * @param signingService a signing function that signs response data and returns signed bytes
     * @return the OCSP response
     */
    public OcspResponse determineStatus(OcspRequest request, SigningFunction signingService) {
        Optional<CertificateStatus> statusOpt = statusRepository.findBySerialNumber(request.serialNumber());

        if (statusOpt.isEmpty()) {
            // Certificate is unknown
            byte[] responseBytes = buildOcspResponseBytes(request.serialNumber(), "unknown", null);
            byte[] signature = signingService.sign(responseBytes);
            return new OcspResponse(
                    request.serialNumber(),
                    CertificateStatus.CertificateStatusValue.UNKNOWN,
                    Optional.empty(),
                    signature);
        }

        CertificateStatus status = statusOpt.get();
        return switch (status.status()) {
            case GOOD -> {
                byte[] responseBytes = buildOcspResponseBytes(request.serialNumber(), "good", null);
                byte[] signature = signingService.sign(responseBytes);
                yield new OcspResponse(
                        request.serialNumber(),
                        CertificateStatus.CertificateStatusValue.GOOD,
                        Optional.empty(),
                        signature);
            }
            case REVOKED -> {
                byte[] responseBytes = buildOcspResponseBytes(
                        request.serialNumber(), "revoked", status.revocationReason().orElse(null));
                byte[] signature = signingService.sign(responseBytes);
                yield new OcspResponse(
                        request.serialNumber(),
                        CertificateStatus.CertificateStatusValue.REVOKED,
                        status.revocationReason(),
                        signature);
            }
            case UNKNOWN -> {
                byte[] responseBytes = buildOcspResponseBytes(request.serialNumber(), "unknown", null);
                byte[] signature = signingService.sign(responseBytes);
                yield new OcspResponse(
                        request.serialNumber(),
                        CertificateStatus.CertificateStatusValue.UNKNOWN,
                        Optional.empty(),
                        signature);
            }
        };
    }

    private byte[] buildOcspResponseBytes(String serialNumber, String status, RevocationReason reason) {
        StringBuilder payload = new StringBuilder();
        payload.append(serialNumber);
        payload.append(status);
        if (reason != null) {
            payload.append(reason.name());
        }
        return payload.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    /**
     * Functional interface for signing OCSP response data.
     */
    @FunctionalInterface
    public interface SigningFunction {
        byte[] sign(byte[] data);
    }
}
