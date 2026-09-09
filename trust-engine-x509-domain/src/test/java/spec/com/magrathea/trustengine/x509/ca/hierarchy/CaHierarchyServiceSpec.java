package spec.com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchy;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyError;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyRepository;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyService;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;
import com.magrathea.trustengine.x509.ca.hierarchy.CaCertificateRenewalRequest;
import com.magrathea.trustengine.x509.ca.hierarchy.CrossCertificationRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.TbsCertificateStruct;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.SigningService;
import com.magrathea.trustengine.x509.certificate.issuance.TbsDerEncoder;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;

import java.math.BigInteger;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

public class CaHierarchyServiceSpec extends CaHierarchyServiceSpecSupport {

    private static final CertificateProfileId PROFILE_ID = new CertificateProfileId(
            "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
    private static final SigningKeyReference CA_KEY_HANDLE = new SigningKeyReference("root-ca-key-001");
    private static final String ROOT_CA_SUBJECT = "CN=Magrathea Root CA 2026,O=Magrathea PKI";

    private static final SigningService SIGNING_SERVICE = (keyReference, tbsCertDer, algorithm) ->
            new byte[]{0x30, 0x45, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x02, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

    // Test-only concrete stand-in for the TbsDerEncoder port (ADR 0020): the
    // domain interface now declares four encoding methods, so a SAM lambda no
    // longer satisfies it. This double returns marker DER bytes for each;
    // real DER encoding is wired by infrastructure adapters.
    private static final TbsDerEncoder TBS_DER_ENCODER = new TbsDerEncoder() {
        public byte[] encodeTbsDer(TbsCertificateStruct struct) { return new byte[]{0x5A, 0x5A}; }
        public byte[] encodeBasicConstraints(boolean ca, int pathLength) {
            return new byte[]{0x30, 0x03, 0x01, 0x01, (byte) (ca ? 0xFF : 0x00)};
        }
        public byte[] encodeKeyUsage(List<KeyUsage> keyUsages) { return new byte[]{0x30, 0x00}; }
        public byte[] encodeExtendedKeyUsage(List<ExtendedKeyUsage> extendedKeyUsages) {
            return new byte[]{0x30, 0x00};
        }
    };

    // ---- createRootCa ----

    public void it_creates_a_root_ca_with_self_signed_certificate() {
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate(ROOT_CA_SUBJECT),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(3650),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(true, 2));

        // Use a simple in-memory repository that stores entries
        java.util.Map<CaIdentity, CaEntry> store = new java.util.HashMap<>();
        CaHierarchyRepository repository = new CaHierarchyRepository() {
            public void store(CaEntry entry) { store.put(entry.identity(), entry); }
            public Optional<CaEntry> findByIdentity(CaIdentity identity) {
                CaEntry found = store.get(identity);
                return found != null ? Optional.of(found) : Optional.empty();
            }
            public List<CaEntry> findAll() { return List.copyOf(store.values()); }
            public List<CaEntry> findRootCAs() { return List.of(); }
            public List<CaEntry> findIntermediateCAs() { return List.of(); }
            public CaHierarchy getHierarchy() { return null; }
        };

        CaIdentity identity = new CaIdentity(ROOT_CA_SUBJECT, CaType.ROOT);

        CaHierarchyService.createRootCa(identity, profile, CA_KEY_HANDLE,
                PROFILE_ID, TBS_DER_ENCODER, SIGNING_SERVICE, repository);

        // Verify the root CA entry was stored
        Optional<CaEntry> stored = repository.findByIdentity(identity);
        shouldEqual(stored.isPresent(), true);
        shouldEqual(stored.get().identity(), identity);
        shouldEqual(stored.get().identity().type(), CaType.ROOT);
    }

    // ---- createIntermediateCa ----

    public void it_creates_an_intermediate_ca_under_root_ca() {
        CaIdentity rootIdentity = new CaIdentity(ROOT_CA_SUBJECT, CaType.ROOT);

        java.util.Map<CaIdentity, CaEntry> store = new java.util.HashMap<>();
        Instant now = Instant.now();
        BasicConstraints caConstraint = new BasicConstraints(true, 2);
        IssuedCertificate rootCert = new IssuedCertificate(
                PROFILE_ID,
                CA_KEY_HANDLE,
                ROOT_CA_SUBJECT,
                ROOT_CA_SUBJECT,
                new TbsCertificateStruct(ROOT_CA_SUBJECT, BigInteger.ONE, ROOT_CA_SUBJECT,
                        now.minus(1, ChronoUnit.DAYS),
                        now.plus(3650, ChronoUnit.DAYS),
                        new byte[]{0x04, 0x00}, List.of()),
                new byte[]{0x30, 0x45},
                caConstraint,
                now.minus(1, ChronoUnit.DAYS),
                now.plus(3650, ChronoUnit.DAYS));
        store.put(rootIdentity, new CaEntry(rootIdentity, rootCert, List.of()));

        CaHierarchyRepository repository = new CaHierarchyRepository() {
            public void store(CaEntry entry) { store.put(entry.identity(), entry); }
            public Optional<CaEntry> findByIdentity(CaIdentity identity) {
                CaEntry found = store.get(identity);
                return found != null ? Optional.of(found) : Optional.empty();
            }
            public List<CaEntry> findAll() { return List.copyOf(store.values()); }
            public List<CaEntry> findRootCAs() { return List.of(); }
            public List<CaEntry> findIntermediateCAs() { return List.of(); }
            public CaHierarchy getHierarchy() { return null; }
        };

        String intermediateSubject = "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI";
        CertificateProfile intermediateProfile = new CertificateProfile(
                new SubjectTemplate(intermediateSubject),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(1825),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(true, 1));
        CaIdentity intermediateIdentity = new CaIdentity(intermediateSubject, CaType.INTERMEDIATE);
        SigningKeyReference intermediateSigningKeyReference = new SigningKeyReference("intermediate-ca-key-001");

        CaHierarchyService.createIntermediateCa(
                intermediateIdentity, intermediateProfile, intermediateSigningKeyReference,
                PROFILE_ID, rootIdentity, TBS_DER_ENCODER, SIGNING_SERVICE, repository);

        Optional<CaEntry> stored = repository.findByIdentity(intermediateIdentity);
        shouldEqual(stored.isPresent(), true);
        shouldEqual(stored.get().identity(), intermediateIdentity);
        shouldEqual(stored.get().identity().type(), CaType.INTERMEDIATE);
    }

    // ---- listHierarchy ----

    public void it_lists_ca_hierarchy_with_root_and_intermediate_cas() {
        Instant now = Instant.now();
        BasicConstraints caConstraint = new BasicConstraints(true, 2);
        CaEntry root = new CaEntry(
                new CaIdentity(ROOT_CA_SUBJECT, CaType.ROOT),
                new IssuedCertificate(
                        PROFILE_ID,
                        CA_KEY_HANDLE,
                        ROOT_CA_SUBJECT,
                        ROOT_CA_SUBJECT,
                        new TbsCertificateStruct(ROOT_CA_SUBJECT, BigInteger.ONE, ROOT_CA_SUBJECT,
                                now.minus(1, ChronoUnit.DAYS),
                                now.plus(3650, ChronoUnit.DAYS),
                                new byte[]{0x04, 0x00}, List.of()),
                        new byte[]{0x30, 0x45},
                        caConstraint,
                        now.minus(1, ChronoUnit.DAYS),
                        now.plus(3650, ChronoUnit.DAYS)),
                List.of());
        CaEntry intermediate = new CaEntry(
                new CaIdentity("CN=Magrathea Intermediate CA 2026,O=Magrathea PKI", CaType.INTERMEDIATE),
                new IssuedCertificate(
                        PROFILE_ID,
                        new SigningKeyReference("intermediate-ca-key-001"),
                        "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI",
                        ROOT_CA_SUBJECT,
                        new TbsCertificateStruct(ROOT_CA_SUBJECT, BigInteger.ONE,
                                "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI",
                                now.minus(1, ChronoUnit.DAYS),
                                now.plus(3650, ChronoUnit.DAYS),
                                new byte[]{0x04, 0x00}, List.of()),
                        new byte[]{0x30, 0x45},
                        caConstraint,
                        now.minus(1, ChronoUnit.DAYS),
                        now.plus(3650, ChronoUnit.DAYS)),
                List.of());

        CaHierarchyRepository repository = new CaHierarchyRepository() {
            public void store(CaEntry entry) { }
            public Optional<CaEntry> findByIdentity(CaIdentity identity) { return Optional.empty(); }
            public List<CaEntry> findAll() { return List.of(root, intermediate); }
            public List<CaEntry> findRootCAs() { return List.of(root); }
            public List<CaEntry> findIntermediateCAs() { return List.of(intermediate); }
            public CaHierarchy getHierarchy() {
                return new CaHierarchy(List.of(root), List.of(intermediate));
            }
        };

        CaHierarchy hierarchy = CaHierarchyService.listHierarchy(repository);

        shouldEqual(hierarchy.rootCAs().size(), 1);
        shouldEqual(hierarchy.rootCAs().get(0).identity().subject(), ROOT_CA_SUBJECT);
        shouldEqual(hierarchy.intermediateCAs().size(), 1);
        shouldEqual(hierarchy.intermediateCAs().get(0).identity().subject(),
                "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI");
    }

    // ---- findCaBySubject ----

    public void it_finds_ca_by_subject_dn() {
        String subject = "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI";
        CaIdentity searchIdentity = new CaIdentity(subject, CaType.INTERMEDIATE);
        Instant now = Instant.now();
        BasicConstraints caConstraint = new BasicConstraints(true, 1);
        CaEntry expectedEntry = new CaEntry(
                searchIdentity,
                new IssuedCertificate(
                        PROFILE_ID,
                        new SigningKeyReference("intermediate-ca-key-001"),
                        subject,
                        ROOT_CA_SUBJECT,
                        new TbsCertificateStruct(ROOT_CA_SUBJECT, BigInteger.ONE,
                                subject,
                                now.minus(1, ChronoUnit.DAYS),
                                now.plus(1825, ChronoUnit.DAYS),
                                new byte[]{0x04, 0x00}, List.of()),
                        new byte[]{0x30, 0x45},
                        caConstraint,
                        now.minus(1, ChronoUnit.DAYS),
                        now.plus(1825, ChronoUnit.DAYS)),
                List.of());

        CaHierarchyRepository repository = new CaHierarchyRepository() {
            public void store(CaEntry entry) { }
            public Optional<CaEntry> findByIdentity(CaIdentity identity) {
                return identity.subject().equals(subject)
                        ? Optional.of(expectedEntry)
                        : Optional.empty();
            }
            public List<CaEntry> findAll() { return List.of(expectedEntry); }
            public List<CaEntry> findRootCAs() { return List.of(); }
            public List<CaEntry> findIntermediateCAs() { return List.of(); }
            public CaHierarchy getHierarchy() { return null; }
        };

        Optional<CaEntry> found = CaHierarchyService.findCaBySubject(subject, repository);
        shouldEqual(found.isPresent(), true);
        shouldEqual(found.get().identity().subject(), subject);
    }

    // ---- crossCertify ----

    public void it_cross_certifies_two_root_cas() {
        String firstSubject = "CN=Magrathea Root CA 2026,O=Magrathea PKI";
        String secondSubject = "CN=Partner Root CA 2026,O=Partner PKI";

        CaIdentity firstIdentity = new CaIdentity(firstSubject, CaType.ROOT);
        CaIdentity secondIdentity = new CaIdentity(secondSubject, CaType.ROOT);
        CrossCertificationRequest request = new CrossCertificationRequest(
                firstIdentity, secondIdentity);

        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate(firstSubject),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(3650),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(true, 0));

        Instant now = Instant.now();
        BasicConstraints caConstraint = new BasicConstraints(true, 0);
        CaHierarchyRepository repository = new CaHierarchyRepository() {
            public void store(CaEntry entry) { }
            public Optional<CaEntry> findByIdentity(CaIdentity identity) {
                IssuedCertificate cert = new IssuedCertificate(
                        PROFILE_ID,
                        CA_KEY_HANDLE,
                        identity.subject(),
                        identity.subject(),
                        new TbsCertificateStruct(identity.subject(), BigInteger.ONE,
                                identity.subject(),
                                now.minus(1, java.time.temporal.ChronoUnit.DAYS),
                                now.plus(3650, java.time.temporal.ChronoUnit.DAYS),
                                new byte[]{0x04, 0x00}, List.of()),
                        new byte[]{0x30, 0x45},
                        caConstraint,
                        now.minus(1, java.time.temporal.ChronoUnit.DAYS),
                        now.plus(3650, java.time.temporal.ChronoUnit.DAYS));
                return Optional.of(new CaEntry(identity, cert, List.of()));
            }
            public List<CaEntry> findAll() { return List.of(); }
            public List<CaEntry> findRootCAs() { return List.of(); }
            public List<CaEntry> findIntermediateCAs() { return List.of(); }
            public CaHierarchy getHierarchy() { return null; }
        };

        CaHierarchyService.crossCertify(request, profile, PROFILE_ID,
                SIGNING_SERVICE, repository);
    }

    // ---- renewCaCertificate ----

    public void it_renews_ca_certificate_with_same_key() {
        String subject = "CN=Magrathea Root CA 2026,O=Magrathea PKI";
        CaIdentity identity = new CaIdentity(subject, CaType.ROOT);
        Instant now = Instant.now();
        BasicConstraints caConstraint = new BasicConstraints(true, 2);
        IssuedCertificate currentCert = new IssuedCertificate(
                PROFILE_ID,
                CA_KEY_HANDLE,
                subject,
                subject,
                new TbsCertificateStruct(subject, BigInteger.ONE, subject,
                        now.minus(1, ChronoUnit.DAYS),
                        now.plus(3650, ChronoUnit.DAYS),
                        new byte[]{0x04, 0x00}, List.of()),
                new byte[]{0x30, 0x45},
                caConstraint,
                now.minus(1, ChronoUnit.DAYS),
                now.plus(3650, ChronoUnit.DAYS));
        Instant newNotBefore = Instant.parse("2026-07-28T00:00:00Z");
        Instant newNotAfter = Instant.parse("2036-07-28T00:00:00Z");
        CaCertificateRenewalRequest request = new CaCertificateRenewalRequest(
                identity, currentCert, newNotBefore, newNotAfter);

        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate(subject),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(3650),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(true, 2));

        CaHierarchyRepository repository = new CaHierarchyRepository() {
            public void store(CaEntry entry) { }
            public Optional<CaEntry> findByIdentity(CaIdentity id) {
                return Optional.of(new CaEntry(id, currentCert, List.of()));
            }
            public List<CaEntry> findAll() { return List.of(); }
            public List<CaEntry> findRootCAs() { return List.of(); }
            public List<CaEntry> findIntermediateCAs() { return List.of(); }
            public CaHierarchy getHierarchy() { return null; }
        };

        CaHierarchyService.renewCaCertificate(request, profile, PROFILE_ID,
                SIGNING_SERVICE, repository);
    }

    // ---- error: parent is not CA ----

    public void it_rejects_creating_intermediate_ca_when_parent_is_not_ca() {
        CaIdentity rootIdentity = new CaIdentity(
                "CN=NonCA Entity,O=Test", CaType.ROOT);
        String intermediateSubject = "CN=Intermediate CA,O=Test";
        CaIdentity intermediateIdentity = new CaIdentity(intermediateSubject, CaType.INTERMEDIATE);
        SigningKeyReference intermediateSigningKeyReference = new SigningKeyReference("intermediate-key-001");

        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate(intermediateSubject),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(1825),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(true, 1));

        Instant now = Instant.now();
        BasicConstraints nonCaConstraint = new BasicConstraints(false, 0);
        CaHierarchyRepository repository = new CaHierarchyRepository() {
            public void store(CaEntry entry) { }
            public Optional<CaEntry> findByIdentity(CaIdentity identity) {
                IssuedCertificate cert = new IssuedCertificate(
                        PROFILE_ID,
                        CA_KEY_HANDLE,
                        identity.subject(),
                        identity.subject(),
                        new TbsCertificateStruct(identity.subject(), BigInteger.ONE,
                                identity.subject(),
                                now.minus(1, ChronoUnit.DAYS),
                                now.plus(3650, ChronoUnit.DAYS),
                                new byte[]{0x04, 0x00}, List.of()),
                        new byte[]{0x30, 0x45},
                        nonCaConstraint,
                        now.minus(1, ChronoUnit.DAYS),
                        now.plus(3650, ChronoUnit.DAYS));
                return Optional.of(new CaEntry(identity, cert, List.of()));
            }
            public List<CaEntry> findAll() { return List.of(); }
            public List<CaEntry> findRootCAs() { return List.of(); }
            public List<CaEntry> findIntermediateCAs() { return List.of(); }
            public CaHierarchy getHierarchy() { return null; }
        };

        CaHierarchyError error = CaHierarchyService.createIntermediateCa(
                intermediateIdentity, profile, intermediateSigningKeyReference,
                PROFILE_ID, rootIdentity, TBS_DER_ENCODER, SIGNING_SERVICE, repository);

        shouldEqual(error instanceof CaHierarchyError.ParentIsNotCa, true);
        CaHierarchyError.ParentIsNotCa parentError = (CaHierarchyError.ParentIsNotCa) error;
        shouldEqual(parentError.parentIdentity(), rootIdentity);
    }

    public void it_rejects_creating_intermediate_ca_when_parent_certificate_is_not_ca() {
        CaIdentity rootIdentity = new CaIdentity(ROOT_CA_SUBJECT, CaType.ROOT);
        String intermediateSubject = "CN=Intermediate CA,O=Test";
        CaIdentity intermediateIdentity = new CaIdentity(intermediateSubject, CaType.INTERMEDIATE);
        SigningKeyReference intermediateSigningKeyReference = new SigningKeyReference("intermediate-key-001");

        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate(intermediateSubject),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(1825),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(true, 1));

        // Parent certificate with CA:FALSE basic constraint
        Instant now = Instant.now();
        BasicConstraints nonCaConstraint = new BasicConstraints(false, 0);
        IssuedCertificate parentCert = new IssuedCertificate(
                PROFILE_ID,
                CA_KEY_HANDLE,
                ROOT_CA_SUBJECT,
                ROOT_CA_SUBJECT,
                new TbsCertificateStruct(ROOT_CA_SUBJECT, BigInteger.ONE, ROOT_CA_SUBJECT,
                        now.minus(1, ChronoUnit.DAYS),
                        now.plus(3650, ChronoUnit.DAYS),
                        new byte[]{0x04, 0x00}, List.of()),
                new byte[]{0x30, 0x45},
                nonCaConstraint,
                now.minus(1, ChronoUnit.DAYS),
                now.plus(3650, ChronoUnit.DAYS));

        java.util.Map<CaIdentity, CaEntry> store = new java.util.HashMap<>();
        store.put(rootIdentity, new CaEntry(rootIdentity, parentCert, List.of()));

        CaHierarchyRepository repository = new CaHierarchyRepository() {
            public void store(CaEntry entry) { store.put(entry.identity(), entry); }
            public Optional<CaEntry> findByIdentity(CaIdentity identity) {
                CaEntry found = store.get(identity);
                return found != null ? Optional.of(found) : Optional.empty();
            }
            public List<CaEntry> findAll() { return List.copyOf(store.values()); }
            public List<CaEntry> findRootCAs() { return List.of(); }
            public List<CaEntry> findIntermediateCAs() { return List.of(); }
            public CaHierarchy getHierarchy() { return null; }
        };

        CaHierarchyError error = CaHierarchyService.createIntermediateCa(
                intermediateIdentity, profile, intermediateSigningKeyReference,
                PROFILE_ID, rootIdentity, TBS_DER_ENCODER, SIGNING_SERVICE, repository);

        shouldEqual(error instanceof CaHierarchyError.ParentIsNotCa, true);
        CaHierarchyError.ParentIsNotCa parentError = (CaHierarchyError.ParentIsNotCa) error;
        shouldEqual(parentError.parentIdentity(), rootIdentity);
    }

    public void it_rejects_creating_intermediate_ca_when_parent_certificate_is_expired() {
        CaIdentity rootIdentity = new CaIdentity(ROOT_CA_SUBJECT, CaType.ROOT);
        String intermediateSubject = "CN=Intermediate CA,O=Test";
        CaIdentity intermediateIdentity = new CaIdentity(intermediateSubject, CaType.INTERMEDIATE);
        SigningKeyReference intermediateSigningKeyReference = new SigningKeyReference("intermediate-key-001");

        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate(intermediateSubject),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(1825),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(true, 1));

        // Parent certificate with CA:TRUE but expired (notAfter in the past)
        Instant now = Instant.now();
        BasicConstraints caConstraint = new BasicConstraints(true, 2);
        Instant expiredNotAfter = now.minus(1, ChronoUnit.DAYS);
        IssuedCertificate parentCert = new IssuedCertificate(
                PROFILE_ID,
                CA_KEY_HANDLE,
                ROOT_CA_SUBJECT,
                ROOT_CA_SUBJECT,
                new TbsCertificateStruct(ROOT_CA_SUBJECT, BigInteger.ONE, ROOT_CA_SUBJECT,
                        expiredNotAfter.minus(3650, ChronoUnit.DAYS),
                        expiredNotAfter,
                        new byte[]{0x04, 0x00}, List.of()),
                new byte[]{0x30, 0x45},
                caConstraint,
                expiredNotAfter.minus(3650, ChronoUnit.DAYS),
                expiredNotAfter);

        java.util.Map<CaIdentity, CaEntry> store = new java.util.HashMap<>();
        store.put(rootIdentity, new CaEntry(rootIdentity, parentCert, List.of()));

        CaHierarchyRepository repository = new CaHierarchyRepository() {
            public void store(CaEntry entry) { store.put(entry.identity(), entry); }
            public Optional<CaEntry> findByIdentity(CaIdentity identity) {
                CaEntry found = store.get(identity);
                return found != null ? Optional.of(found) : Optional.empty();
            }
            public List<CaEntry> findAll() { return List.copyOf(store.values()); }
            public List<CaEntry> findRootCAs() { return List.of(); }
            public List<CaEntry> findIntermediateCAs() { return List.of(); }
            public CaHierarchy getHierarchy() { return null; }
        };

        CaHierarchyError error = CaHierarchyService.createIntermediateCa(
                intermediateIdentity, profile, intermediateSigningKeyReference,
                PROFILE_ID, rootIdentity, TBS_DER_ENCODER, SIGNING_SERVICE, repository);

        shouldEqual(error instanceof CaHierarchyError.ParentCertificateExpired, true);
        CaHierarchyError.ParentCertificateExpired expiredError =
                (CaHierarchyError.ParentCertificateExpired) error;
        shouldEqual(expiredError.parentIdentity(), rootIdentity);
    }
}
