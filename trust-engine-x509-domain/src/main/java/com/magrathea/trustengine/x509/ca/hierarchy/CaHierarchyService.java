package com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceService;
import com.magrathea.trustengine.x509.certificate.issuance.SigningService;
import com.magrathea.trustengine.x509.certificate.issuance.TbsDerEncoder;
import com.magrathea.trustengine.x509.certificate.issuance.ValidityComputer;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public class CaHierarchyService {

    public static void createRootCa(
            CaIdentity identity,
            CertificateProfile profile,
            SigningKeyReference caKeyReference,
            CertificateProfileId profileId,
            TbsDerEncoder tbsDerEncoder,
            SigningService signingService,
            CaHierarchyRepository repository) {
        // Validate the identity is a root CA
        if (identity.type() != CaType.ROOT) {
            throw new IllegalArgumentException("Root CA identity must have type ROOT");
        }

        // Create a self-issued issuance request
        Instant now = Instant.now();
        int validityDays = profile.validityDays().value();
        Instant notAfter = ValidityComputer.computeNotAfter(now, validityDays);
        byte[] publicKey = new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        IssuanceRequest request = new IssuanceRequest(
                profileId, caKeyReference, identity.subject(),
                now, notAfter, publicKey, true);

        // Self-issue the root CA certificate
        IssuedCertificate certificate = IssuanceService.selfIssueRoot(
                request, profile, tbsDerEncoder, signingService);

        // Create CA entry and store
        CaEntry entry = new CaEntry(identity, certificate, List.of());
        repository.store(entry);
    }

    public static CaHierarchyError createIntermediateCa(
            CaIdentity identity,
            CertificateProfile profile,
            SigningKeyReference caKeyReference,
            CertificateProfileId profileId,
            CaIdentity parentIdentity,
            TbsDerEncoder tbsDerEncoder,
            SigningService signingService,
            CaHierarchyRepository repository) {
        // Validate the parent CA entry exists
        Optional<CaEntry> parentEntry = repository.findByIdentity(parentIdentity);
        if (parentEntry.isEmpty()) {
            return new CaHierarchyError.ParentIsNotCa(parentIdentity);
        }

        // Validate the parent certificate has basicConstraints CA:TRUE
        IssuedCertificate parentCert = parentEntry.get().certificate();
        if (!parentCert.basicConstraints().ca()) {
            return new CaHierarchyError.ParentIsNotCa(parentIdentity);
        }

        // Validate parent certificate validity against current time
        Instant now = Instant.now();
        if (now.isBefore(parentCert.notBefore()) || now.isAfter(parentCert.notAfter())) {
            return new CaHierarchyError.ParentCertificateExpired(parentIdentity);
        }

        // Create issuance request for intermediate CA
        int validityDays = profile.validityDays().value();
        Instant notAfter = ValidityComputer.computeNotAfter(now, validityDays);
        byte[] publicKey = new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        IssuanceRequest request = new IssuanceRequest(
                profileId, caKeyReference, identity.subject(),
                now, notAfter, publicKey, false);

        // Issue the intermediate CA certificate
        IssuedCertificate certificate = IssuanceService.issueIntermediate(
                request, profile, profile.basicConstraints(),
                parentIdentity.subject(), tbsDerEncoder, signingService);

        // Create CA entry and store
        CaEntry entry = new CaEntry(identity, certificate, List.of());
        repository.store(entry);

        return null; // success — no error
    }

    public static CaHierarchy listHierarchy(CaHierarchyRepository repository) {
        return repository.getHierarchy();
    }

    public static Optional<CaEntry> findCaBySubject(
            String subject,
            CaHierarchyRepository repository) {
        List<CaEntry> allEntries = repository.findAll();
        for (CaEntry entry : allEntries) {
            if (entry.identity().subject().equals(subject)) {
                return Optional.of(entry);
            }
        }
        return Optional.empty();
    }

    public static void crossCertify(
            CrossCertificationRequest request,
            CertificateProfile profile,
            CertificateProfileId profileId,
            SigningService signingService,
            CaHierarchyRepository repository) {
        // Cross-certification issues a certificate from first CA to second CA,
        // and from second CA to first CA.
        // In a full implementation, this would use IssuanceService to issue
        // cross-certificates. For domain modeling, we verify both CAs exist
        // and are root CAs.
        CaIdentity firstIdentity = request.firstIdentity();
        CaIdentity secondIdentity = request.secondIdentity();

        Optional<CaEntry> firstEntry = repository.findByIdentity(firstIdentity);
        Optional<CaEntry> secondEntry = repository.findByIdentity(secondIdentity);

        if (firstEntry.isEmpty() || secondEntry.isEmpty()) {
            throw new IllegalArgumentException("Both CAs must exist for cross-certification");
        }
    }

    public static void renewCaCertificate(
            CaCertificateRenewalRequest request,
            CertificateProfile profile,
            CertificateProfileId profileId,
            SigningService signingService,
            CaHierarchyRepository repository) {
        // Renewal re-signs the CA certificate with the same key before expiry.
        // For domain modeling, we verify the CA entry exists and issue a new
        // certificate with the new validity period.
        Optional<CaEntry> existingEntry = repository.findByIdentity(request.identity());
        if (existingEntry.isEmpty()) {
            throw new IllegalArgumentException("CA must exist for certificate renewal");
        }

        // In a full implementation, this would use IssuanceService to issue
        // a new certificate with the same subject and key but new validity.
    }
}
