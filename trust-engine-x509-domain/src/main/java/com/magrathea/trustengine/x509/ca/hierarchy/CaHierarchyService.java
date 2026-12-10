package com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.certificate.issuance.IssuanceError;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceService;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import java.time.Instant;
import java.util.Optional;

/** Domain decisions for admitting a certificate authority into a hierarchy. */
public final class CaHierarchyService {
    private CaHierarchyService() {}

    public static Optional<CaHierarchyError> intermediateCaRejection(
            CaIdentity identity,
            CertificateProfile profile,
            CaIdentity parentIdentity,
            Instant now,
            Optional<CaIssuerCertificateFacts> parentFacts) {
        if (now == null) {
            throw new IllegalArgumentException("now must not be null");
        }
        if (identity.type() != CaType.INTERMEDIATE) {
            return Optional.of(new CaHierarchyError.IdentityMustBeIntermediate(identity));
        }
        if (parentFacts.isEmpty()) {
            return Optional.of(new CaHierarchyError.ParentIsNotCa(parentIdentity));
        }

        CaIssuerCertificateFacts issuerFacts = parentFacts.orElseThrow();
        var parentConstraints = issuerFacts.basicConstraints();
        if (!parentConstraints.ca()) {
            return Optional.of(new CaHierarchyError.ParentIsNotCa(parentIdentity));
        }
        if (now.isBefore(issuerFacts.notBefore()) || now.isAfter(issuerFacts.notAfter())) {
            return Optional.of(new CaHierarchyError.ParentCertificateExpired(parentIdentity));
        }
        Optional<IssuanceError.PathLengthViolation> violation = IssuanceService.pathLengthViolation(
                profile.basicConstraints().pathLength(), parentConstraints);
        return violation.map(pathLength -> new CaHierarchyError.PathLengthExceeded(
                parentIdentity, pathLength.requested(), pathLength.max()));
    }
}
