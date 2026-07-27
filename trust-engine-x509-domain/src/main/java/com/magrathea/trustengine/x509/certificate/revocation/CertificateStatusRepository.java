package com.magrathea.trustengine.x509.certificate.revocation;

import java.util.Optional;

/**
 * Repository interface for checking certificate status.
 */
public interface CertificateStatusRepository {

    /**
     * Find the status of a certificate by its serial number.
     *
     * @param serialNumber the certificate serial number
     * @return the certificate status, or empty if the certificate is unknown
     */
    Optional<CertificateStatus> findBySerialNumber(String serialNumber);
}
