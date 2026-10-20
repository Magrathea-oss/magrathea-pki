package com.magrathea.trustengine.x509.distribution;

import java.util.Base64;
import java.util.Optional;

public class CertificateDistributionService {

    private final CertificateRepository repository;

    public CertificateDistributionService(CertificateRepository repository) {
        this.repository = repository;
    }

    public DownloadResult downloadCertificate(CertificateDownloadRequest request) {
        Optional<byte[]> cert = repository.findBySerial(request.serialNumber());
        if (cert.isEmpty()) {
            return new DownloadResult.Failure(
                    new DistributionError.CertificateNotFound(request.serialNumber()));
        }
        byte[] der = cert.get();
        return new DownloadResult.Success(request.encoding() == CertificateEncoding.DER ? der : encodePem(der));
    }

    private byte[] encodePem(byte[] der) {
        // @TODO: replace with proper PEM parser/encoder
        String base64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der);
        StringBuilder pem = new StringBuilder();
        pem.append("-----BEGIN CERTIFICATE-----\n").append(base64);
        if (!base64.endsWith("\n")) pem.append('\n');
        pem.append("-----END CERTIFICATE-----\n");
        return pem.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }
}
