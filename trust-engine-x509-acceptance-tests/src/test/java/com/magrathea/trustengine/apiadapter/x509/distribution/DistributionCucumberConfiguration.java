package com.magrathea.trustengine.apiadapter.x509.distribution;

import com.magrathea.trustengine.application.x509.distribution.CertificateChainEncoderPort;
import com.magrathea.trustengine.application.x509.distribution.CertificateChainSourcePort;
import com.magrathea.trustengine.application.x509.distribution.DownloadCertificatePort;
import com.magrathea.trustengine.application.x509.distribution.DownloadCertificateUseCase;
import com.magrathea.trustengine.application.x509.distribution.DownloadChainPort;
import com.magrathea.trustengine.application.x509.distribution.DownloadChainUseCase;
import com.magrathea.trustengine.infrastructure.x509.distribution.BouncyCastleCertificateChainEncoderAdapter;
import com.magrathea.trustengine.infrastructure.x509.distribution.inmemory.InMemoryCertificateRepository;
import com.magrathea.trustengine.x509.distribution.CertificateDistributionService;
import com.magrathea.trustengine.x509.distribution.CertificateRepository;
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
        CertificateDistributionService certificateDistributionService(CertificateRepository repository) {
            return new CertificateDistributionService(repository);
        }

        @Bean
        DownloadCertificatePort downloadCertificatePort(CertificateDistributionService service) {
            return new DownloadCertificateUseCase(service);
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
