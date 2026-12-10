package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.util.Objects;

/**
 * Command to create an intermediate CA under an existing root CA.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-002.
 *
 * @param identity        the intermediate CA identity (subject and type INTERMEDIATE)
 * @param profile         the certificate profile defining validity, constraints, and extensions
 * @param subjectKeyReference the opaque PKI-owned reference for the intermediate CA's subject key
 * @param profileId       the certificate profile ID for the intermediate CA certificate
 * @param parentIdentity  the identity of the parent root CA
 */
public record CreateIntermediateCaCommand(
        CaIdentity identity,
        CertificateProfile profile,
        SigningKeyReference subjectKeyReference,
        CertificateProfileId profileId,
        CaIdentity parentIdentity) {

    public CreateIntermediateCaCommand {
        Objects.requireNonNull(identity, "identity must not be null");
        Objects.requireNonNull(profile, "profile must not be null");
        Objects.requireNonNull(subjectKeyReference, "subjectKeyReference must not be null");
        Objects.requireNonNull(profileId, "profileId must not be null");
        Objects.requireNonNull(parentIdentity, "parentIdentity must not be null");
    }
}
