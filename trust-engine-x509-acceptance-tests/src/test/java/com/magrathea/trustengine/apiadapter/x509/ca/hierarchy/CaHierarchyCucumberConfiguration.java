package com.magrathea.trustengine.apiadapter.x509.ca.hierarchy;

import com.magrathea.trustengine.apiadapter.x509.issuerprofile.IssuerSigningProfileFixtures;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CaEntryBySubjectQueryPort;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CaHierarchyEntryRepositoryPort;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CaSubjectPublicKeyPort;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CrossCertifyPort;
import com.magrathea.trustengine.application.x509.ca.hierarchy.RenewCaCertificatePort;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CaHierarchyProjectionQueryPort;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CaHierarchyQueryPort;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CreateRootCaPort;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CreateIntermediateCaPort;
import com.magrathea.trustengine.application.x509.ca.hierarchy.ListHierarchyPort;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CreateRootCaUseCase;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CreateIntermediateCaUseCase;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CrossCertifyUseCase;
import com.magrathea.trustengine.application.x509.ca.hierarchy.FindCaUseCase;
import com.magrathea.trustengine.application.x509.ca.hierarchy.ListHierarchyUseCase;
import com.magrathea.trustengine.application.x509.ca.hierarchy.RenewCaCertificateUseCase;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateSigningCoordinator;
import com.magrathea.trustengine.application.x509.certificate.issuance.IssuerContentSigningPort;
import com.magrathea.trustengine.application.x509.certificate.issuance.TbsDerEncoderPort;
import com.magrathea.trustengine.infrastructure.x509.ca.hierarchy.inmemory.InMemoryCaHierarchyRepository;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.BouncyCastleTbsDerEncoder;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;
import reactor.core.publisher.Mono;

/**
 * Spring test configuration for CA hierarchy Cucumber acceptance tests.
 *
 * <p>Provides an in-memory repository, test-local P-256 keys and JCA signer, and the
 * use-case ports. Production KMS key resolution and signing are not wired here.
 */
@CucumberContextConfiguration
@ContextConfiguration(classes = CaHierarchyCucumberConfiguration.TestConfiguration.class)
public class CaHierarchyCucumberConfiguration {

    @Configuration
    static class TestConfiguration {

        /**
         * In-memory CA hierarchy repository for test storage.
         */
        @Bean
        InMemoryCaHierarchyRepository inMemoryCaHierarchyRepository() {
            return new InMemoryCaHierarchyRepository();
        }

        @Bean
        CaHierarchyTestSigningKeys caHierarchyTestSigningKeys() {
            return new CaHierarchyTestSigningKeys();
        }

        /** Inbound port: root creation uses the application signer and test-local key resolver. */
        @Bean
        CreateRootCaPort createRootCaUseCase(
                CertificateSigningCoordinator signingCoordinator,
                CaSubjectPublicKeyPort subjectPublicKeys,
                CaHierarchyEntryRepositoryPort entries,
                Clock caHierarchyClock) {
            return new CreateRootCaUseCase(signingCoordinator, subjectPublicKeys, entries, caHierarchyClock);
        }

        /** Inbound port: intermediate creation uses the application signer and test-local key resolver. */
        @Bean
        CreateIntermediateCaPort createIntermediateCaUseCase(
                CertificateSigningCoordinator signingCoordinator,
                CaSubjectPublicKeyPort subjectPublicKeys,
                CaHierarchyEntryRepositoryPort entries,
                Clock caHierarchyClock) {
            return new CreateIntermediateCaUseCase(
                    signingCoordinator, subjectPublicKeys, entries, caHierarchyClock);
        }

        /**
         * Inbound port: list hierarchy use case.
         */
        @Bean
        ListHierarchyPort listHierarchyUseCase(CaHierarchyProjectionQueryPort projectionQuery) {
            return new ListHierarchyUseCase(projectionQuery);
        }

        /**
         * Inbound port: find CA use case.
         */
        @Bean
        CaHierarchyQueryPort findCaUseCase(CaEntryBySubjectQueryPort entryQuery) {
            return new FindCaUseCase(entryQuery);
        }

        /**
         * BC-backed TBS DER encoder port (infrastructure, ADR 0016 §5).
         */
        @Bean
        TbsDerEncoderPort bouncyCastleTbsDerEncoder() {
            return new BouncyCastleTbsDerEncoder();
        }

        @Bean
        CaSubjectPublicKeyPort caSubjectPublicKeyPort(CaHierarchyTestSigningKeys signingKeys) {
            return keyReference -> Mono.fromCallable(
                    () -> signingKeys.publicKey(keyReference).getEncoded());
        }

        @Bean
        Clock caHierarchyClock() {
            return Clock.fixed(Instant.parse("2026-10-24T00:00:00Z"), ZoneOffset.UTC);
        }

        @Bean
        IssuerContentSigningPort certificateSigningPort(CaHierarchyTestSigningKeys signingKeys) {
            return (keyReference, tbsCertificateDer, algorithm) -> Mono.fromCallable(
                    () -> signingKeys.sign(keyReference, tbsCertificateDer, algorithm.wireToken()));
        }

        @Bean
        CertificateSigningCoordinator certificateSigningCoordinator(
                TbsDerEncoderPort tbsDerEncoderPort, IssuerContentSigningPort certificateSigningPort) {
            return new CertificateSigningCoordinator(tbsDerEncoderPort, certificateSigningPort,
                    IssuerSigningProfileFixtures.profileSelection(), () -> Mono.just(java.math.BigInteger.ONE));
        }

        /** Inbound port: cross-certify use case using application-owned signing and DER ports. */
        @Bean
        CrossCertifyPort crossCertifyUseCase(
                CertificateSigningCoordinator signingCoordinator,
                CaSubjectPublicKeyPort subjectPublicKeys,
                CaHierarchyEntryRepositoryPort entries,
                Clock caHierarchyClock) {
            return new CrossCertifyUseCase(
                    signingCoordinator, subjectPublicKeys, entries, caHierarchyClock);
        }

        /**
         * Inbound port: renew CA certificate use case.
         */
        @Bean
        RenewCaCertificatePort renewCaCertificateUseCase(
                CertificateSigningCoordinator signingCoordinator,
                CaSubjectPublicKeyPort subjectPublicKeys,
                CaHierarchyEntryRepositoryPort entries) {
            return new RenewCaCertificateUseCase(signingCoordinator, subjectPublicKeys, entries);
        }
    }
}
