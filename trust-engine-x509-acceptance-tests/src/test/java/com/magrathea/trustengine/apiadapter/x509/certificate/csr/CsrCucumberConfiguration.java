package com.magrathea.trustengine.apiadapter.x509.certificate.csr;

import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.profile.SnakeYamlCsrProofProfiles;
import com.magrathea.trustengine.application.x509.certificate.csr.CertificateTemplateFormationPort;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrParsingPort;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrSignatureValidationPort;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrValidationPort;
import com.magrathea.trustengine.application.x509.certificate.csr.FormTemplateUseCase;
import com.magrathea.trustengine.application.x509.certificate.csr.ValidateCsrUseCase;
import com.magrathea.trustengine.infrastructure.x509.certificate.csr.JcaCsrParserAdapter;
import com.magrathea.trustengine.infrastructure.x509.certificate.csr.JcaCsrValidatorAdapter;
import io.cucumber.spring.CucumberContextConfiguration;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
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
 * <p>Provides infrastructure adapters, application ports, and a test KeyPair
 * bean for generating test CSRs.
 */
@CucumberContextConfiguration
@ContextConfiguration(classes = CsrCucumberConfiguration.TestConfiguration.class)
public class CsrCucumberConfiguration {

    @Configuration
    static class TestConfiguration {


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
         * Outbound port: PKCS#10 cryptographic validation via JCA infrastructure.
         */
        @Bean
        @Primary
        public CsrSignatureValidationPort csrSignatureValidationPort() {
            return new JcaCsrValidatorAdapter();
        }

        /** Inbound port delegates CSR validation to the infrastructure adapter. */
        @Bean
        public CsrValidationPort csrValidationPort(
                CsrSignatureValidationPort signatureValidationPort) throws IOException {
            byte[] yaml = Files.readAllBytes(Path.of("../config/profiles/x509/csr-proof/ecdsa-sha256.yaml"));
            return new ValidateCsrUseCase(new SnakeYamlCsrProofProfiles(Optional.of(yaml)), signatureValidationPort);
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
