package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.time.Instant;
import java.util.Objects;

/**
 * Command to renew a CA certificate by re-signing with the same key before expiry.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-008.
 *
 * @param identity       the CA identity to renew
 * @param profile        the certificate profile for the renewed certificate
 * @param profileId      the certificate profile ID
 * @param signingKeyReference the opaque PKI-owned reference for the issuing key
 * @param subjectPublicKeyReference the opaque PKI-owned reference for the CA subject key
 * @param newNotBefore   the new not-before instant
 * @param newNotAfter    the new not-after instant
 */
public record RenewCaCertificateCommand(
        CaIdentity identity,
        CertificateProfile profile,
        CertificateProfileId profileId,
        SigningKeyReference signingKeyReference,
        SigningKeyReference subjectPublicKeyReference,
        Instant newNotBefore,
        Instant newNotAfter) {

    public RenewCaCertificateCommand {
        Objects.requireNonNull(identity, "identity must not be null");
        Objects.requireNonNull(profile, "profile must not be null");
        Objects.requireNonNull(profileId, "profileId must not be null");
        Objects.requireNonNull(signingKeyReference, "signingKeyReference must not be null");
        Objects.requireNonNull(subjectPublicKeyReference, "subjectPublicKeyReference must not be null");
        Objects.requireNonNull(newNotBefore, "newNotBefore must not be null");
        Objects.requireNonNull(newNotAfter, "newNotAfter must not be null");
    }
}
