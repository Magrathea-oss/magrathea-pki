package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.util.Objects;

/**
 * Command to create a root CA with a self-signed certificate and key pair.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-001.
 *
 * @param identity the root CA identity (subject and type ROOT)
 * @param profile  the certificate profile defining validity, constraints, and extensions
 * @param signingKeyReference the opaque PKI-owned reference for the root CA's signing key
 * @param profileId  the certificate profile ID for the root CA certificate
 */
public record CreateRootCaCommand(
        CaIdentity identity,
        CertificateProfile profile,
        SigningKeyReference signingKeyReference,
        CertificateProfileId profileId) {

    public CreateRootCaCommand {
        Objects.requireNonNull(identity, "identity must not be null");
        Objects.requireNonNull(profile, "profile must not be null");
        Objects.requireNonNull(signingKeyReference, "signingKeyReference must not be null");
        Objects.requireNonNull(profileId, "profileId must not be null");
    }
}
