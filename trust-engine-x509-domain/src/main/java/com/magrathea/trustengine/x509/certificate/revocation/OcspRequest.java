package com.magrathea.trustengine.x509.certificate.revocation;

/**
 * An OCSP request for a single certificate.
 *
 * @param serialNumber the serial number of the certificate being queried
 */
public record OcspRequest(
        String serialNumber) {
}
