package com.magrathea.trustengine.application.x509.certificate.issuance;

import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.profile.CertificateProfile;

/**
 * Port for DER-encoding a certificate from its issuance request, profile, and
 * domain {@link IssuedCertificate} record into a DER-encoded X.509 certificate
 * byte array.
 *
 * <p>The implementation uses ASN.1 libraries (e.g. BouncyCastle) to build the
 * TBSCertificate and wrap it with the signature into a DER Certificate.
 *
 * <p>Traceability: UC-X509-CERT-ISSUANCE; feature
 * {@code features/x509/certificate-issuance.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-ISSUANCE-001.
 */
public interface CertificateDerEncoder {
    byte[] encode(IssuanceRequest request, CertificateProfile profile, IssuedCertificate certificate);
}
