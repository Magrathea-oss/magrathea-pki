package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.util.Objects;

/**
 * Command to cross-certify between two root CAs (mesh trust).
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-007.
 *
 * @param firstIdentity  identity of the first root CA
 * @param secondIdentity identity of the second root CA
 * @param profile        the certificate profile for cross-certificates
 * @param profileId      the certificate profile ID
 * @param firstKeyHandle  the KMS key handle for the first CA
 * @param secondKeyHandle the KMS key handle for the second CA
 */
public record CrossCertifyCommand(
        CaIdentity firstIdentity,
        CaIdentity secondIdentity,
        CertificateProfile profile,
        CertificateProfileId profileId,
        KeyHandle firstKeyHandle,
        KeyHandle secondKeyHandle) {

    public CrossCertifyCommand {
        Objects.requireNonNull(firstIdentity, "firstIdentity must not be null");
        Objects.requireNonNull(secondIdentity, "secondIdentity must not be null");
        Objects.requireNonNull(profile, "profile must not be null");
        Objects.requireNonNull(profileId, "profileId must not be null");
        Objects.requireNonNull(firstKeyHandle, "firstKeyHandle must not be null");
        Objects.requireNonNull(secondKeyHandle, "secondKeyHandle must not be null");
    }
}
