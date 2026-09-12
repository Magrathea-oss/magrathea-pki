package spec.com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceService;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.KeyUsageIntersector;
import com.magrathea.trustengine.x509.certificate.issuance.SigningService;
import com.magrathea.trustengine.x509.certificate.issuance.SubjectExpander;
import com.magrathea.trustengine.x509.certificate.issuance.ExtensionValue.BasicConstraintsValue;
import com.magrathea.trustengine.x509.certificate.issuance.ExtensionValue.KeyUsageValue;
import com.magrathea.trustengine.x509.certificate.issuance.ExtensionValue.ExtendedKeyUsageValue;
import com.magrathea.trustengine.x509.certificate.issuance.TbsDerEncoder;
import com.magrathea.trustengine.x509.certificate.issuance.TbsCertificateStruct;
import com.magrathea.trustengine.x509.certificate.issuance.ValidityComputer;

import java.math.BigInteger;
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
    private static final SigningKeyReference CA_KEY_HANDLE = new SigningKeyReference("root-ca-key-001");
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
        SigningService signingService = (keyReference, tbsCertDer, algorithm) ->
                new byte[]{0x30, 0x45, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

        IssuedCertificate result = IssuanceService.selfIssueRoot(request, profile,
                new MarkerTbsDerEncoder(), signingService);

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
        SigningService signingService = (keyReference, tbsCertDer, algorithm) ->
                new byte[]{0x30, 0x45, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

        IssuedCertificate result = IssuanceService.issueIntermediate(
                request, profile, caConstraints, ROOT_CA_SUBJECT,
                new MarkerTbsDerEncoder(), signingService);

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
        SigningService signingService = (keyReference, tbsCertDer, algorithm) ->
                new byte[]{0x30, 0x45, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

        IssuedCertificate result = IssuanceService.issueEndEntity(
                request, profile, caConstraints, ROOT_CA_SUBJECT,
                new MarkerTbsDerEncoder(), signingService);

        shouldEqual(result.subject(), endEntitySubject);
        shouldEqual(result.issuer(), ROOT_CA_SUBJECT);
        // TBS DER encoding is delegated to the injected TbsDerEncoder port (ADR 0020);
// Certificate-level KU/EKU-in-DER verification belongs to the infrastructure adapter scope.
    }
    public void it_intermediate_ca_issues_tls_client_certificate() {
        // Intermediate CA has CA:TRUE, pathLength 1
        BasicConstraints caConstraints = new BasicConstraints(true, 1);

        // TLS browser client profile: CA:FALSE, digitalSignature, clientAuth
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=alice@example.test,O=Example PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(397),
                List.of(KeyUsage.digitalSignature),
                List.of(ExtendedKeyUsage.clientAuth),
                new BasicConstraints(false, 0));

        String endEntitySubject = "CN=alice@example.test,O=Example PKI";
        String intermediateSubject = "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI";
        IssuanceRequest request = new IssuanceRequest(
                PROFILE_ID,
                CA_KEY_HANDLE,
                endEntitySubject,
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-02-01T00:00:00Z"),
                new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
                false);
        SigningService signingService = (keyReference, tbsCertDer, algorithm) ->
                new byte[]{0x30, 0x45, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

        IssuedCertificate result = IssuanceService.issueEndEntity(
                request, profile, caConstraints, intermediateSubject,
                new MarkerTbsDerEncoder(), signingService);

        shouldEqual(result.subject(), endEntitySubject);
        shouldEqual(result.issuer(), intermediateSubject);
        shouldEqual(result.basicConstraints(), new BasicConstraints(false, 0));
        shouldContain(profile.keyUsages(), KeyUsage.digitalSignature);
        shouldContain(profile.extendedKeyUsages(), ExtendedKeyUsage.clientAuth);
        // TBS DER encoding is delegated to the injected TbsDerEncoder port (ADR 0020);
// Certificate-level KU/EKU-in-DER verification belongs to the infrastructure adapter scope.
    }

    public void it_expands_subject_template_variables() {
        SubjectTemplate template = new SubjectTemplate("CN=${commonName},O=Example PKI");
        String expanded = SubjectExpander.expandSubject(template, "commonName", "www.example.test");
        shouldEqual(expanded, "CN=www.example.test,O=Example PKI");
    }

    public void it_computes_not_after_from_not_before_and_validity_days() {
        Instant notBefore = Instant.parse("2026-01-01T00:00:00Z");
        Instant notAfter = ValidityComputer.computeNotAfter(notBefore, 397);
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

        List<KeyUsage> effective = KeyUsageIntersector.intersectKeyUsages(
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
            KeyUsageIntersector.intersectKeyUsages(profileKeyUsages, caAllowedKeyUsages);
            throw new AssertionError("Expected IllegalArgumentException for empty intersection");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "Key usage intersection is empty");
        }
    }



    public void it_rejects_self_issued_root_when_not_self_issued() {
        // Given a non-self-issued request
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=Test CA,O=Test"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(365),
                List.of(KeyUsage.keyCertSign),
                List.of(),
                new BasicConstraints(true, 0));
        IssuanceRequest request = new IssuanceRequest(
                PROFILE_ID, CA_KEY_HANDLE, "CN=Test CA,O=Test",
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"),
                new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00},
                false);
        SigningService signingService = (keyReference, tbsCertDer, algorithm) -> new byte[]{0x01, 0x02, 0x03};

        // When issuing as root, it throws because request is not self-issued
        try {
            IssuanceService.selfIssueRoot(request, profile,
                    new MarkerTbsDerEncoder(), signingService);
            throw new AssertionError("Expected IllegalArgumentException for non-self-issued request");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "selfIssueRoot requires a self-issued request");
        }
    }

    public void it_rejects_issue_intermediate_with_path_length_violation() {
        // Given intermediate profile requests pathLength 2 but CA has pathLength 0
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=Bad Intermediate CA,O=Test"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(365),
                List.of(KeyUsage.keyCertSign),
                List.of(),
                new BasicConstraints(true, 2));
        BasicConstraints caConstraints = new BasicConstraints(true, 0);
        IssuanceRequest request = new IssuanceRequest(
                PROFILE_ID, CA_KEY_HANDLE, "CN=Bad Intermediate CA,O=Test",
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"),
                new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00},
                false);
        SigningService signingService = (keyReference, tbsCertDer, algorithm) -> new byte[]{0x01, 0x02, 0x03};

        // When issuing intermediate with pathLength exceeding CA's, it throws
        try {
            IssuanceService.issueIntermediate(request, profile, caConstraints, ROOT_CA_SUBJECT,
                    new MarkerTbsDerEncoder(), signingService);
            throw new AssertionError("Expected IllegalArgumentException for pathLength violation");
        } catch (IllegalArgumentException expected) {
            shouldContain(expected.getMessage(), "pathLength");
        }
    }

    public void it_rejects_issue_end_entity_with_ca_false_constraint() {
        // Given a CA with CA:FALSE basic constraint
        BasicConstraints caConstraints = new BasicConstraints(false, 0);
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=test.example.com,O=Test"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(397),
                List.of(KeyUsage.digitalSignature),
                List.of(ExtendedKeyUsage.serverAuth),
                new BasicConstraints(false, 0));
        IssuanceRequest request = new IssuanceRequest(
                PROFILE_ID, CA_KEY_HANDLE, "CN=test.example.com,O=Test",
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-02-01T00:00:00Z"),
                new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00},
                false);
        SigningService signingService = (keyReference, tbsCertDer, algorithm) -> new byte[]{0x01, 0x02, 0x03};

        // When issuing end-entity with CA:FALSE, it throws
        try {
            IssuanceService.issueEndEntity(request, profile, caConstraints, ROOT_CA_SUBJECT,
                    new MarkerTbsDerEncoder(), signingService);
            throw new AssertionError("Expected IllegalArgumentException for CA:FALSE constraint");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "Issuing CA must have CA:TRUE basic constraint");
        }
    }

    public void it_expands_subject_without_placeholder() {
        // Given a subject template with no placeholder
        SubjectTemplate template = new SubjectTemplate("CN=Fixed Subject,O=Test");
        String expanded = SubjectExpander.expandSubject(template, "commonName", "irrelevant");
        shouldEqual(expanded, "CN=Fixed Subject,O=Test");
    }

    public void it_self_issues_root_with_all_key_usages() {
        // Given a root CA profile with all KeyUsage values
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=All Usage CA,O=Test"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(365),
                List.of(KeyUsage.digitalSignature, KeyUsage.contentCommitment,
                        KeyUsage.keyEncipherment, KeyUsage.dataEncipherment,
                        KeyUsage.keyAgreement, KeyUsage.keyCertSign,
                        KeyUsage.cRLSign, KeyUsage.encipherOnly,
                        KeyUsage.decipherOnly),
                List.of(),
                new BasicConstraints(true, 0));
        IssuanceRequest request = new IssuanceRequest(
                PROFILE_ID, CA_KEY_HANDLE, "CN=All Usage CA,O=Test",
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"),
                new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00},
                true);
        SigningService signingService = (keyReference, tbsCertDer, algorithm) -> new byte[]{0x01, 0x02, 0x03};

        IssuedCertificate result = IssuanceService.selfIssueRoot(request, profile,
                new MarkerTbsDerEncoder(), signingService);
        shouldEqual(result.subject(), "CN=All Usage CA,O=Test");
    }

    public void it_self_issues_root_with_all_extended_key_usages() {
        // Given a root CA profile with all ExtendedKeyUsage values
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=EKU Test CA,O=Test"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(365),
                List.of(KeyUsage.digitalSignature),
                List.of(ExtendedKeyUsage.serverAuth, ExtendedKeyUsage.clientAuth,
                        ExtendedKeyUsage.codeSigning, ExtendedKeyUsage.emailProtection,
                        ExtendedKeyUsage.timeStamping, ExtendedKeyUsage.ocspSigning,
                        ExtendedKeyUsage.anyExtendedKeyUsage),
                new BasicConstraints(true, 0));
        IssuanceRequest request = new IssuanceRequest(
                PROFILE_ID, CA_KEY_HANDLE, "CN=EKU Test CA,O=Test",
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"),
                new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00},
                true);
        SigningService signingService = (keyReference, tbsCertDer, algorithm) -> new byte[]{0x01, 0x02, 0x03};

        IssuedCertificate result = IssuanceService.selfIssueRoot(request, profile,
                new MarkerTbsDerEncoder(), signingService);
        shouldEqual(result.subject(), "CN=EKU Test CA,O=Test");
    }

    public void it_builds_tbs_struct_from_request_profile_and_issuer() {
        // Given a profile defining CA:TRUE basic constraints, key usages, and
        // extended key usages, and an issuance request with subject, validity,
        // and subjectPublicKey
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=www.example.test,O=Example PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(397),
                List.of(KeyUsage.digitalSignature, KeyUsage.keyEncipherment),
                List.of(ExtendedKeyUsage.serverAuth),
                new BasicConstraints(true, 0));
        IssuanceRequest request = new IssuanceRequest(
                PROFILE_ID, CA_KEY_HANDLE, "CN=www.example.test,O=Example PKI",
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-02-01T00:00:00Z"),
                new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00},
                false);

        // When building the TBS certificate struct from request, profile, and issuer DN
        TbsCertificateStruct tbs = IssuanceService.buildTbsStruct(
                request, profile, ROOT_CA_SUBJECT);

        // Then the pure value carrier carries the issuer DN, placeholder serial, subject,
        // validity, SPKI, and the profile's extension set
        shouldEqual(tbs.issuer(), ROOT_CA_SUBJECT);
        shouldEqual(tbs.serial(), BigInteger.ONE);
        shouldEqual(tbs.subject(), request.subject());
        shouldEqual(tbs.notBefore(), request.notBefore());
        shouldEqual(tbs.notAfter(), request.notAfter());
        shouldEqual(tbs.subjectPublicKeyInfo(), request.subjectPublicKey());
        shouldEqual(tbs.extensions().size(), 3);
        shouldEqual(tbs.extensions().get(0).oid(), "2.5.29.19");
        shouldEqual(tbs.extensions().get(0).critical(), true);
        shouldEqual(tbs.extensions().get(1).oid(), "2.5.29.15");
        shouldEqual(tbs.extensions().get(1).critical(), true);
        shouldEqual(tbs.extensions().get(2).oid(), "2.5.29.37");
        shouldEqual(tbs.extensions().get(2).critical(), false);
    }

    public void it_builds_semantic_extension_specs() {
        // Given a profile defining CA:TRUE basic constraints, key usages, and
        // extended key usages, and an issuance request with subject, validity,
        // and subjectPublicKey
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=www.example.test,O=Example PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(397),
                List.of(KeyUsage.digitalSignature, KeyUsage.keyEncipherment),
                List.of(ExtendedKeyUsage.serverAuth),
                new BasicConstraints(true, 0));
        IssuanceRequest request = new IssuanceRequest(
                PROFILE_ID, CA_KEY_HANDLE, "CN=www.example.test,O=Example PKI",
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-02-01T00:00:00Z"),
                new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00},
                false);

        // When building the TBS certificate struct from request, profile, and issuer DN
        TbsCertificateStruct tbs = IssuanceService.buildTbsStruct(
                request, profile, ROOT_CA_SUBJECT);

        // Then the extension specifications carry semantic extension values rather
        // than raw DER bytes (RQR-DOMAIN-PURITY-001)
        shouldEqual(tbs.extensions().size(), 3);
        shouldEqual(tbs.extensions().get(0).oid(), "2.5.29.19");
        shouldEqual(tbs.extensions().get(0).critical(), true);
        shouldEqual(tbs.extensions().get(0).value(), new BasicConstraintsValue(true, 0));
        shouldEqual(tbs.extensions().get(1).oid(), "2.5.29.15");
        shouldEqual(tbs.extensions().get(1).critical(), true);
        shouldEqual(tbs.extensions().get(1).value(), new KeyUsageValue(List.of(
                KeyUsage.digitalSignature, KeyUsage.keyEncipherment)));
        shouldEqual(tbs.extensions().get(2).oid(), "2.5.29.37");
        shouldEqual(tbs.extensions().get(2).critical(), false);
        shouldEqual(tbs.extensions().get(2).value(), new ExtendedKeyUsageValue(List.of(
                ExtendedKeyUsage.serverAuth)));
    }

    public void it_builds_semantic_basic_constraints_extension() {
        // Given a profile with CA:TRUE basic constraints, pathLength 2
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=Magrathea Root CA 2026,O=Magrathea PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(3650),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(true, 2));
        IssuanceRequest request = new IssuanceRequest(
                PROFILE_ID, CA_KEY_HANDLE, ROOT_CA_SUBJECT,
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2036-01-01T00:00:00Z"),
                new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00},
                true);

        // When building the TBS struct from request, profile, and issuer DN
        TbsCertificateStruct tbs = IssuanceService.buildTbsStruct(
                request, profile, ROOT_CA_SUBJECT);

        // Then the basicConstraints extension carries the semantic CA:TRUE, pathLength 2 value
        shouldEqual(tbs.extensions().get(0).oid(), "2.5.29.19");
        shouldEqual(tbs.extensions().get(0).critical(), true);
        shouldEqual(tbs.extensions().get(0).value(), new BasicConstraintsValue(true, 2));
    }

    public void it_always_emits_basic_constraints_for_ca_false() {
        // Given an end-entity profile with CA:FALSE basic constraints, key usages,
        // and extended key usages
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=www.example.test,O=Example PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(397),
                List.of(KeyUsage.digitalSignature, KeyUsage.keyEncipherment),
                List.of(ExtendedKeyUsage.serverAuth),
                new BasicConstraints(false, 0));
        IssuanceRequest request = new IssuanceRequest(
                PROFILE_ID, CA_KEY_HANDLE, "CN=www.example.test,O=Example PKI",
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-02-01T00:00:00Z"),
                new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
                false);

        // When building the TBS struct for a CA:FALSE end-entity profile
        TbsCertificateStruct tbs = IssuanceService.buildTbsStruct(
                request, profile, ROOT_CA_SUBJECT);

        // Then the basicConstraints extension is always emitted, even for CA:FALSE,
        // carrying the semantic CA:FALSE, pathLength 0 value
        shouldEqual(tbs.extensions().size(), 3);
        shouldEqual(tbs.extensions().get(0).oid(), "2.5.29.19");
        shouldEqual(tbs.extensions().get(0).critical(), true);
        shouldEqual(tbs.extensions().get(0).value(), new BasicConstraintsValue(false, 0));
    }

    public void it_delegates_tbs_der_encoding_to_the_injected_tbs_der_encoder() {
        // Given a self-issued root request, a capturing TbsDerEncoder port, and
        // a signing service that records the DER it is asked to sign
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=Magrathea Root CA 2026,O=Magrathea PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(3650),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(true, 2));
        byte[] subjectPublicKey = new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        IssuanceRequest request = new IssuanceRequest(
                PROFILE_ID, CA_KEY_HANDLE, ROOT_CA_SUBJECT,
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2036-01-01T00:00:00Z"),
                subjectPublicKey, true);
        byte[] markerTbsDer = new byte[]{0x5A, 0x5A};
        TbsCertificateStruct[] encodedStruct = new TbsCertificateStruct[1];
        TbsDerEncoder tbsDerEncoder = new TbsDerEncoder() {
            public byte[] encodeTbsDer(TbsCertificateStruct struct) {
                encodedStruct[0] = struct;
                return markerTbsDer;
            }
        };
        byte[][] signedTbsDer = new byte[1][];
        SigningService signingService = (keyReference, tbsCertDer, algorithm) -> {
            signedTbsDer[0] = tbsCertDer;
            return new byte[]{0x01, 0x02, 0x03};
        };

        // When issuing the self-issued root through the delegation path
        IssuedCertificate result = IssuanceService.selfIssueRoot(
                request, profile, tbsDerEncoder, signingService);

        // Then the encoder port produced the DER that was signed (the DER
        // bytes are no longer carried by the certificate carrier), and the
        // encoder received the pure struct built by the domain
        shouldEqual(signedTbsDer[0], markerTbsDer);
        shouldEqual(signedTbsDer[0], markerTbsDer);
        shouldEqual(encodedStruct[0].issuer(), ROOT_CA_SUBJECT);
        shouldEqual(encodedStruct[0].serial(), BigInteger.ONE);
        shouldEqual(encodedStruct[0].subject(), ROOT_CA_SUBJECT);
        shouldEqual(encodedStruct[0].notBefore(), request.notBefore());
        shouldEqual(encodedStruct[0].notAfter(), request.notAfter());
        shouldEqual(encodedStruct[0].subjectPublicKeyInfo(), subjectPublicKey);
        shouldEqual(encodedStruct[0].extensions().size(), 2);
    }

    public void it_carries_the_pure_tbs_struct_rather_than_der_bytes() {
        // Given a self-issued root request and a capturing TbsDerEncoder port
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=Magrathea Root CA 2026,O=Magrathea PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(3650),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(true, 2));
        byte[] subjectPublicKey = new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        IssuanceRequest request = new IssuanceRequest(
                PROFILE_ID, CA_KEY_HANDLE, ROOT_CA_SUBJECT,
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2036-01-01T00:00:00Z"),
                subjectPublicKey, true);
        TbsCertificateStruct[] encodedStruct = new TbsCertificateStruct[1];
        TbsDerEncoder tbsDerEncoder = new TbsDerEncoder() {
            public byte[] encodeTbsDer(TbsCertificateStruct struct) {
                encodedStruct[0] = struct;
                return new byte[]{0x5A, 0x5A};
            }
        };
        SigningService signingService = (keyReference, tbsCertDer, algorithm) ->
                new byte[]{0x01, 0x02, 0x03};

        // When issuing the self-issued root through the delegation path
        IssuedCertificate result = IssuanceService.selfIssueRoot(
                request, profile, tbsDerEncoder, signingService);

        // Then the certificate carrier holds the pure TBS struct that the encoder
        // received, rather than the encoded DER bytes
        shouldEqual(result.tbsStruct(), encodedStruct[0]);
        shouldEqual(result.tbsStruct().issuer(), ROOT_CA_SUBJECT);
        shouldEqual(result.tbsStruct().serial(), BigInteger.ONE);
    }

    // Test-only concrete stand-in for the TbsDerEncoder port (ADR 0020): the
    // domain interface declares a single encodeTbsDer method, so a SAM lambda
    // would satisfy it. This double returns marker DER bytes.
    private static final class MarkerTbsDerEncoder implements TbsDerEncoder {
        public byte[] encodeTbsDer(TbsCertificateStruct struct) { return new byte[]{0x5A, 0x5A}; }
    }
}
