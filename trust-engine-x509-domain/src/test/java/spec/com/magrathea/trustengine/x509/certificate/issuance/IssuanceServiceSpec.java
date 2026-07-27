package spec.com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceError;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceService;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.SigningService;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;

import java.time.Instant;
import java.util.List;

public class IssuanceServiceSpec extends IssuanceServiceSpecSupport {

    private static final CertificateProfileId PROFILE_ID = new CertificateProfileId(
            "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
    private static final KeyHandle CA_KEY_HANDLE = new KeyHandle("root-ca-key-001");
    private static final String ROOT_CA_SUBJECT = "CN=Magrathea Root CA 2026,O=Magrathea PKI";

    public void it_self_issues_root_ca_certificate() {
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=Magrathea Root CA 2026,O=Magrathea PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(3650),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(true, 2));
        IssuanceRequest request = new IssuanceRequest(
                PROFILE_ID,
                CA_KEY_HANDLE,
                ROOT_CA_SUBJECT,
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2036-01-01T00:00:00Z"),
                new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
                true);
        SigningService signingService = (keyHandle, tbsCertDer, algorithm) ->
                new byte[]{0x30, 0x45, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

        IssuedCertificate result = IssuanceService.selfIssueRoot(request, profile, signingService);

        shouldEqual(result.subject(), ROOT_CA_SUBJECT);
        shouldEqual(result.issuer(), ROOT_CA_SUBJECT);
    }

    public void it_root_ca_issues_intermediate_ca_certificate() {
        // Root CA has basicConstraints CA:TRUE, pathLength 2
        BasicConstraints caConstraints = new BasicConstraints(true, 2);

        // Intermediate CA profile: CA:TRUE, pathLength 1, validity 1825 days
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=Magrathea Intermediate CA 2026,O=Magrathea PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(1825),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(true, 1));

        String intermediateSubject = "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI";
        IssuanceRequest request = new IssuanceRequest(
                PROFILE_ID,
                CA_KEY_HANDLE,
                intermediateSubject,
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2031-01-01T00:00:00Z"),
                new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
                false);
        SigningService signingService = (keyHandle, tbsCertDer, algorithm) ->
                new byte[]{0x30, 0x45, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

        IssuedCertificate result = IssuanceService.issueIntermediate(
                request, profile, caConstraints, ROOT_CA_SUBJECT, signingService);

        shouldEqual(result.subject(), intermediateSubject);
        shouldEqual(result.issuer(), ROOT_CA_SUBJECT);
    }

    public void it_intermediate_ca_issues_tls_server_certificate() {
        // Intermediate CA has CA:TRUE, pathLength 1
        BasicConstraints caConstraints = new BasicConstraints(true, 1);

        // TLS server profile: CA:FALSE, digitalSignature + keyEncipherment, serverAuth
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=www.example.test,O=Example PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(397),
                List.of(KeyUsage.digitalSignature, KeyUsage.keyEncipherment),
                List.of(ExtendedKeyUsage.serverAuth),
                new BasicConstraints(false, 0));

        String endEntitySubject = "CN=www.example.test,O=Example PKI";
        IssuanceRequest request = new IssuanceRequest(
                PROFILE_ID,
                CA_KEY_HANDLE,
                endEntitySubject,
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-02-01T00:00:00Z"),
                new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
                false);
        SigningService signingService = (keyHandle, tbsCertDer, algorithm) ->
                new byte[]{0x30, 0x45, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

        IssuedCertificate result = IssuanceService.issueEndEntity(
                request, profile, caConstraints, ROOT_CA_SUBJECT, signingService);

        shouldEqual(result.subject(), endEntitySubject);
        shouldEqual(result.issuer(), ROOT_CA_SUBJECT);

        // Verify the basicConstraints DER encoding reflects CA:FALSE
        // Search for the basicConstraints OID (2.5.29.19) in the certificate DER
        // and check the OCTET STRING value is an empty SEQUENCE (CA:FALSE default)
        byte[] certDer = result.certificateDer();
        // OID 2.5.29.19 encodes as: 0x06, 0x03, 0x55, 0x1D, 0x13
        // Find the OCTET STRING after this OID in the extension SEQUENCE
        boolean foundEmptyBc = false;
        for (int i = 0; i < certDer.length - 5; i++) {
            if (certDer[i] == 0x06 && certDer[i + 1] == 0x03
                    && certDer[i + 2] == 0x55
                    && certDer[i + 3] == 0x1D
                    && certDer[i + 4] == 0x13) {
                // Found basicConstraints OID
                // Skip OID + critical BOOLEAN + OCTET STRING header
                // Structure: SEQUENCE { OID, BOOLEAN, OCTET STRING }
                // After OID: BOOLEAN (01 01 FF) = 3 bytes
                // Then OCTET STRING (04 <len>) = 2 bytes + value
                int octetStringStart = i + 5 + 3 + 2; // OID(5) + BOOLEAN(3) + OCTET STRING tag+len(2)
                // Check if the OCTET STRING value is an empty SEQUENCE (30 00)
                // CA:FALSE with no pathLength = empty SEQUENCE
                if (certDer[octetStringStart] == 0x30 && certDer[octetStringStart + 1] == 0x00) {
                    foundEmptyBc = true;
                }
                break;
            }
        }
        shouldEqual(foundEmptyBc, true);
    }

    public void it_expands_subject_template_variables() {
        SubjectTemplate template = new SubjectTemplate("CN=${commonName},O=Example PKI");
        String expanded = IssuanceService.expandSubject(template, "commonName", "www.example.test");
        shouldEqual(expanded, "CN=www.example.test,O=Example PKI");
    }

    public void it_computes_not_after_from_not_before_and_validity_days() {
        Instant notBefore = Instant.parse("2026-01-01T00:00:00Z");
        Instant notAfter = IssuanceService.computeNotAfter(notBefore, 397);
        // 397 days after 2026-01-01T00:00:00Z = 2027-02-02T00:00:00Z (2026 has 365 days)
        shouldEqual(notAfter, Instant.parse("2027-02-02T00:00:00Z"));
    }

    public void it_enforces_key_usage_intersection() {
        // Profile defines keyUsages digitalSignature, keyEncipherment, dataEncipherment
        List<KeyUsage> profileKeyUsages = List.of(
                KeyUsage.digitalSignature,
                KeyUsage.keyEncipherment,
                KeyUsage.dataEncipherment);
        // CA constraint disallows dataEncipherment
        List<KeyUsage> caAllowedKeyUsages = List.of(
                KeyUsage.digitalSignature,
                KeyUsage.keyEncipherment);

        List<KeyUsage> effective = IssuanceService.intersectKeyUsages(
                profileKeyUsages, caAllowedKeyUsages);

        shouldEqual(effective.size(), 2);
        shouldEqual(effective.get(0), KeyUsage.digitalSignature);
        shouldEqual(effective.get(1), KeyUsage.keyEncipherment);
    }

    public void it_rejects_empty_key_usage_intersection() {
        // Profile defines keyUsages that are all disallowed by CA
        List<KeyUsage> profileKeyUsages = List.of(KeyUsage.dataEncipherment);
        List<KeyUsage> caAllowedKeyUsages = List.of(KeyUsage.digitalSignature);

        // Should throw when intersection is empty
        try {
            IssuanceService.intersectKeyUsages(profileKeyUsages, caAllowedKeyUsages);
            throw new AssertionError("Expected IllegalArgumentException for empty intersection");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "Key usage intersection is empty");
        }
    }

    public void it_rejects_issuance_with_unknown_profile() {
        // Profile does not exist
        java.util.Optional<IssuanceError> error = IssuanceService.validateProfile(PROFILE_ID);
        shouldEqual(error.isPresent(), true);
        shouldEqual(error.get() instanceof IssuanceError.UnknownProfile, true);
    }

    public void it_rejects_issuance_with_ca_key_not_found() {
        // CA key not found in KMS
        java.util.Optional<IssuanceError> error = IssuanceService.validateCaKeyExists(CA_KEY_HANDLE);
        shouldEqual(error.isPresent(), true);
        shouldEqual(error.get() instanceof IssuanceError.CaKeyNotFound, true);
    }

    public void it_rejects_issuance_with_expired_ca_certificate() {
        // CA certificate is outside its validity period
        Instant caNotBefore = Instant.parse("2025-01-01T00:00:00Z");
        Instant caNotAfter = Instant.parse("2026-01-01T00:00:00Z");
        Instant now = Instant.parse("2026-07-24T12:00:00Z");
        java.util.Optional<IssuanceError> error = IssuanceService.validateCaValidity(caNotBefore, caNotAfter, now);
        shouldEqual(error.isPresent(), true);
        shouldEqual(error.get() instanceof IssuanceError.ExpiredCaCertificate, true);
    }

    public void it_rejects_path_length_violation() {
        // Requested pathLength exceeds CA's pathLength
        int requested = 1;
        int caPathLength = 0;
        java.util.Optional<IssuanceError> error = IssuanceService.validatePathLength(requested, caPathLength);
        shouldEqual(error.isPresent(), true);
        shouldEqual(error.get() instanceof IssuanceError.PathLengthViolation, true);
        IssuanceError.PathLengthViolation violation = (IssuanceError.PathLengthViolation) error.get();
        shouldEqual(violation.requested(), requested);
        shouldEqual(violation.max(), caPathLength);
    }
}
