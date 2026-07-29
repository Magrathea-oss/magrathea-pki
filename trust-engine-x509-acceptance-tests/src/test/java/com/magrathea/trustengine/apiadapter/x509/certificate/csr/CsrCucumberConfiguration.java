package com.magrathea.trustengine.apiadapter.x509.certificate.csr;

import com.magrathea.trustengine.application.x509.certificate.csr.CertificateTemplateFormationPort;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrParsingPort;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrValidationPort;
import com.magrathea.trustengine.application.x509.certificate.csr.FormTemplateUseCase;
import com.magrathea.trustengine.infrastructure.x509.certificate.csr.inmemory.InMemoryCsrRepository;
import com.magrathea.trustengine.infrastructure.x509.certificate.csr.JcaCsrParserAdapter;
import com.magrathea.trustengine.infrastructure.x509.certificate.csr.JcaCsrValidatorAdapter;
import com.magrathea.trustengine.x509.certificate.csr.CertificateTemplateService;
import com.magrathea.trustengine.x509.certificate.csr.CsrParser;
import com.magrathea.trustengine.x509.certificate.csr.CsrValidator;
import io.cucumber.spring.CucumberContextConfiguration;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.test.context.ContextConfiguration;

/**
 * Spring test configuration for CSR handling Cucumber acceptance tests.
 *
 * <p>Provides domain services, infrastructure adapters, use-case ports,
 * repository, and a test KeyPair bean for generating test CSRs.
 */
@CucumberContextConfiguration
@ContextConfiguration(classes = CsrCucumberConfiguration.TestConfiguration.class)
public class CsrCucumberConfiguration {

    @Configuration
    static class TestConfiguration {

        /**
         * Domain service: CSR parser.
         * Delegates to the pure domain {@link CsrParser}.
         */
        @Bean
        CsrParser csrParser() {
            return new CsrParser();
        }

        /**
         * Domain service: CSR validator.
         * Delegates to the pure domain {@link CsrValidator}.
         */
        @Bean
        CsrValidator csrValidator() {
            return new CsrValidator();
        }

        /**
         * Domain service: certificate template service.
         * Delegates to the pure domain {@link CertificateTemplateService}.
         */
        @Bean
        CertificateTemplateService certificateTemplateService() {
            return new CertificateTemplateService();
        }

        /**
         * In-memory CSR repository for test storage.
         */
        @Bean
        InMemoryCsrRepository inMemoryCsrRepository() {
            return new InMemoryCsrRepository();
        }

        /**
         * Inbound port: CSR parsing via JCA infrastructure adapter.
         * <p>
         * Marked {@code @Primary} to resolve the single {@link CsrParsingPort} bean
         * when multiple candidates are registered.
         */
        @Bean
        @Primary
        public CsrParsingPort csrParsingPort() {
            return new JcaCsrParserAdapter();
        }

        /**
         * Inbound port: CSR validation via JCA infrastructure adapter.
         * <p>
         * Marked {@code @Primary} to resolve the single {@link CsrValidationPort} bean
         * when multiple candidates are registered.
         */
        @Bean
        @Primary
        public CsrValidationPort csrValidationPort() {
            return new JcaCsrValidatorAdapter();
        }

        /**
         * Inbound port: certificate template formation use case.
         */
        @Bean
        CertificateTemplateFormationPort certificateTemplateFormationPort() {
            return new FormTemplateUseCase();
        }

        /**
         * Test KeyPair for generating EC P-256 test CSRs.
         */
        @Bean
        KeyPair testKeyPair() throws Exception {
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC");
            keyGen.initialize(256, SecureRandom.getInstanceStrong());
            return keyGen.generateKeyPair();
        }
    }
}
