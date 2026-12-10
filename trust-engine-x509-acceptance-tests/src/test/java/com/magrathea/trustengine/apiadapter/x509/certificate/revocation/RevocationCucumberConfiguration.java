package com.magrathea.trustengine.apiadapter.x509.certificate.revocation;

import com.magrathea.trustengine.apiadapter.x509.issuerprofile.IssuerSigningProfileFixtures;
import com.magrathea.trustengine.application.x509.certificate.revocation.CertificateStatusLookupPort;
import com.magrathea.trustengine.application.x509.certificate.revocation.CheckCertificateStatusUseCase;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlGenerationPort;
import com.magrathea.trustengine.application.x509.certificate.revocation.OcspResponsePort;
import com.magrathea.trustengine.application.x509.certificate.revocation.ocsp.SignOcspResponseUseCase;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.profile.SnakeYamlOcspSigningProfiles;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.infrastructure.x509.certificate.revocation.BouncyCastleOcspResponseEncoderAdapter;
import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatus;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.revocation.CrlService;
import com.magrathea.trustengine.x509.certificate.revocation.OcspService;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import io.cucumber.spring.CucumberContextConfiguration;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import reactor.core.publisher.Mono;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = {RevocationCucumberConfiguration.TestConfiguration.class})
public class RevocationCucumberConfiguration {

    public static final String ROOT_CA_ISSUER = "CN=Magrathea Root CA 2026,O=Magrathea PKI";
    public static final String INTERMEDIATE_CA_ISSUER = "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI";
    public static final String NON_EXISTENT_CA_ISSUER = "CN=NonExistent CA,O=Magrathea PKI";
    public static final CaId ROOT_CA_ID = new CaId(UUID.fromString("00000000-0000-0000-0000-000000000001"));
    public static final CaId INTERMEDIATE_CA_ID = new CaId(UUID.fromString("00000000-0000-0000-0000-000000000002"));
    public static final CaId NON_EXISTENT_CA_ID = new CaId(UUID.fromString("00000000-0000-0000-0000-000000000003"));

    @Configuration
    static class TestConfiguration {

        @Bean
        OcspResponderCertificateFixture.Certificates ocspResponderCertificates(ManagedRevocationKeys keys)
                throws Exception {
            return OcspResponderCertificateFixture.issue(keys, Instant.now());
        }

        @Bean
        Clock ocspClock() {
            return Clock.systemUTC();
        }

        @Bean
        InMemoryRevocationRepository revocationRepository() {
            return new InMemoryRevocationRepository();
        }

        @Bean
        CertificateStatusLookupPort certificateStatusLookupPort() {
            return new InMemoryCertificateStatusLookupPort();
        }

        @Bean
        CrlService crlService() {
            return new CrlService();
        }

        @Bean
        OcspService ocspService() {
            return new OcspService();
        }

        @Bean(destroyMethod = "close")
        ManagedRevocationKeys managedRevocationKeys() throws Exception {
            return new ManagedRevocationKeys();
        }

        @Bean
        CrlGenerationPort crlGenerationPort(CrlService crlService, ManagedRevocationKeys keys, Clock ocspClock) {
            return keys.useCase(crlService, IssuerSigningProfileFixtures.profileSelection(), ocspClock);
        }

        @Bean
        OcspResponsePort ocspResponsePort(CertificateStatusLookupPort statusLookup, OcspService ocspService,
                OcspResponderCertificateFixture.Certificates certificates, ManagedRevocationKeys keys, Clock ocspClock) {
            var credential = certificates.credential();
            var profile = """
                    schemaVersion: x509-ocsp-responder-v1
                    signatureSuite: SHA-256-with-ECDSA
                    certificateIdDigest: SHA_1
                    """.getBytes(StandardCharsets.UTF_8);
            var catalog = new SnakeYamlOcspSigningProfiles(Map.of(credential.signingKey(), profile));
            var signing = new SignOcspResponseUseCase(id -> id.equals(ROOT_CA_ID) ? Mono.just(credential) : Mono.empty(),
                    catalog, IssuerSigningProfileFixtures.profileSelection(), new BouncyCastleOcspResponseEncoderAdapter(
                            keys.worker()), keys.signer());
            return new CheckCertificateStatusUseCase(statusLookup, ocspService, signing, ocspClock);
        }

    }

    /** In-memory test double for the issuer-scoped application lookup port. */
    static final class InMemoryCertificateStatusLookupPort implements CertificateStatusLookupPort {

        private final Map<CertificateId, CertificateStatus> statusMap = new HashMap<>();

        void registerGood(CertificateId certificateId) {
            statusMap.put(certificateId, new CertificateStatus(
                    certificateId, CertificateStatus.CertificateStatusValue.GOOD, Optional.empty(), Optional.empty()));
        }

        void registerRevoked(CertificateId certificateId, Instant revocationTime, RevocationReason reason) {
            statusMap.put(certificateId, new CertificateStatus(
                    certificateId, CertificateStatus.CertificateStatusValue.REVOKED,
                    Optional.of(reason), Optional.of(revocationTime)));
        }

        void clear() {
            statusMap.clear();
        }

        @Override
        public Mono<CertificateStatus> findByCertificateId(CertificateId certificateId) {
            return Mono.justOrEmpty(statusMap.get(certificateId));
        }
    }
}
