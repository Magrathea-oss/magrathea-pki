package com.magrathea.trustengine.apiadapter.x509.distribution;

import com.magrathea.trustengine.application.x509.distribution.CertificateChainEncoderPort;
import com.magrathea.trustengine.application.x509.distribution.CertificateChainSourcePort;
import com.magrathea.trustengine.application.x509.distribution.CertificatePemEncoderPort;
import com.magrathea.trustengine.application.x509.distribution.CertificateSourcePort;
import com.magrathea.trustengine.application.x509.distribution.DownloadCertificatePort;
import com.magrathea.trustengine.application.x509.distribution.DownloadCertificateUseCase;
import com.magrathea.trustengine.application.x509.distribution.DownloadChainPort;
import com.magrathea.trustengine.application.x509.distribution.DownloadChainUseCase;
import com.magrathea.trustengine.infrastructure.x509.distribution.BouncyCastleCertificateChainEncoderAdapter;
import com.magrathea.trustengine.infrastructure.x509.distribution.BouncyCastleCertificatePemEncoderAdapter;
import com.magrathea.trustengine.infrastructure.x509.distribution.inmemory.InMemoryCertificateRepository;
import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = {DistributionCucumberConfiguration.TestConfiguration.class})
public class DistributionCucumberConfiguration {

    @Configuration
    static class TestConfiguration {

        @Bean
        InMemoryCertificateRepository certificateRepository() {
            return new InMemoryCertificateRepository();
        }

        @Bean
        CertificatePemEncoderPort certificatePemEncoderPort() {
            return new BouncyCastleCertificatePemEncoderAdapter();
        }

        @Bean
        DownloadCertificatePort downloadCertificatePort(
                CertificateSourcePort source, CertificatePemEncoderPort pemEncoder) {
            return new DownloadCertificateUseCase(source, pemEncoder);
        }

        @Bean
        CertificateChainEncoderPort certificateChainEncoderPort() {
            return new BouncyCastleCertificateChainEncoderAdapter();
        }

        @Bean
        DownloadChainPort downloadChainPort(
                CertificateChainSourcePort source, CertificateChainEncoderPort encoder) {
            return new DownloadChainUseCase(source, encoder);
        }
    }
}
