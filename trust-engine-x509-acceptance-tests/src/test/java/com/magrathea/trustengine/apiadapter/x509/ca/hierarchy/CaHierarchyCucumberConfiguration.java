package com.magrathea.trustengine.apiadapter.x509.ca.hierarchy;

import com.magrathea.trustengine.application.x509.ca.hierarchy.CaHierarchyManagementPort;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CaHierarchyQueryPort;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CreateRootCaUseCase;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CreateIntermediateCaUseCase;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CrossCertifyUseCase;
import com.magrathea.trustengine.application.x509.ca.hierarchy.FindCaUseCase;
import com.magrathea.trustengine.application.x509.ca.hierarchy.ListHierarchyUseCase;
import com.magrathea.trustengine.application.x509.ca.hierarchy.RenewCaCertificateUseCase;
import com.magrathea.trustengine.application.x509.certificate.issuance.TbsDerEncoderPort;
import com.magrathea.trustengine.infrastructure.x509.ca.hierarchy.inmemory.InMemoryCaHierarchyRepository;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.BouncyCastleTbsDerEncoder;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.SynchronousTbsDerEncoderAdapter;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyRepository;
import com.magrathea.trustengine.x509.certificate.issuance.SigningService;
import com.magrathea.trustengine.x509.certificate.issuance.TbsDerEncoder;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.test.context.ContextConfiguration;

/**
 * Spring test configuration for CA hierarchy Cucumber acceptance tests.
 *
 * <p>Provides the in-memory repository, signing service stub, and all
 * use-case ports for the 8 CA hierarchy scenarios.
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

        /**
         * CA hierarchy repository exposed via the domain interface.
         * <p>
         * Marked {@code @Primary} to resolve the single {@link CaHierarchyRepository} bean.
         */
        @Bean
        @Primary
        CaHierarchyRepository caHierarchyRepository(InMemoryCaHierarchyRepository repo) {
            return repo;
        }

        /**
         * Signing service stub that returns fixed signatures for tests.
         */
        @Bean
        SigningService signingService() {
            return (SigningKeyReference keyReference, byte[] tbsCertDer, String algorithm) ->
                    new byte[]{0x30, 0x45, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x02, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        }

        /**
         * Inbound port: create root CA use case.
         * <p>
         * Wires the synchronous TBS DER encoder (ADR 0020 Stage 3) ahead of
         * signing so TBS certificate DER is encoded before signature computation.
         */
        @Bean
        CaHierarchyManagementPort createRootCaUseCase(
                TbsDerEncoder tbsDerEncoder,
                SigningService signingService,
                CaHierarchyRepository repository) {
            return new CreateRootCaUseCase(tbsDerEncoder, signingService, repository);
        }

        /**
         * Inbound port: create intermediate CA use case.
         * <p>
         * Wires the synchronous TBS DER encoder (ADR 0020 Stage 3) ahead of
         * signing so TBS certificate DER is encoded before signature computation.
         */
        @Bean
        CaHierarchyManagementPort createIntermediateCaUseCase(
                TbsDerEncoder tbsDerEncoder,
                SigningService signingService,
                CaHierarchyRepository repository) {
            return new CreateIntermediateCaUseCase(tbsDerEncoder, signingService, repository);
        }

        /**
         * Inbound port: list hierarchy use case.
         */
        @Bean
        CaHierarchyQueryPort listHierarchyUseCase(CaHierarchyRepository repository) {
            return new ListHierarchyUseCase(repository);
        }

        /**
         * Inbound port: find CA use case.
         */
        @Bean
        CaHierarchyQueryPort findCaUseCase(CaHierarchyRepository repository) {
            return new FindCaUseCase(repository);
        }

        /**
         * BC-backed TBS DER encoder port (infrastructure, ADR 0016 §5).
         */
        @Bean
        TbsDerEncoderPort bouncyCastleTbsDerEncoder() {
            return new BouncyCastleTbsDerEncoder();
        }

        /**
         * Synchronous TBS DER encoder adapter satisfying the pure domain
         * {@link TbsDerEncoder} port over {@link TbsDerEncoderPort}.
         */
        @Bean
        TbsDerEncoder synchronousTbsDerEncoder(TbsDerEncoderPort tbsDerEncoderPort) {
            return new SynchronousTbsDerEncoderAdapter(tbsDerEncoderPort);
        }

        /**
         * Inbound port: cross-certify use case.
         */
        @Bean
        CaHierarchyManagementPort crossCertifyUseCase(
                TbsDerEncoder tbsDerEncoder,
                SigningService signingService,
                CaHierarchyRepository repository) {
            return new CrossCertifyUseCase(tbsDerEncoder, signingService, repository);
        }

        /**
         * Inbound port: renew CA certificate use case.
         */
        @Bean
        CaHierarchyManagementPort renewCaCertificateUseCase(
                TbsDerEncoder tbsDerEncoder,
                SigningService signingService,
                CaHierarchyRepository repository) {
            return new RenewCaCertificateUseCase(tbsDerEncoder, signingService, repository);
        }
    }
}
