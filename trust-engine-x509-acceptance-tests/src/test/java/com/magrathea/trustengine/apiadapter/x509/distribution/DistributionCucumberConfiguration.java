package com.magrathea.trustengine.apiadapter.x509.distribution;

import com.magrathea.trustengine.application.x509.distribution.CertificateDistributionPort;
import com.magrathea.trustengine.application.x509.distribution.DownloadCertificateUseCase;
import com.magrathea.trustengine.application.x509.distribution.DownloadChainUseCase;
import com.magrathea.trustengine.infrastructure.x509.distribution.inmemory.InMemoryCertificateRepository;
import com.magrathea.trustengine.x509.distribution.CertificateDistributionService;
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
        CertificateDistributionService certificateDistributionService(
                InMemoryCertificateRepository repository) {
            return new CertificateDistributionService(repository);
        }

        @Bean
        DownloadCertificateUseCase downloadCertificateUseCase(
                CertificateDistributionService distributionService) {
            return new DownloadCertificateUseCase(distributionService);
        }

        @Bean
        DownloadChainUseCase downloadChainUseCase(
                CertificateDistributionService distributionService) {
            return new DownloadChainUseCase(distributionService);
        }

        /**
         * Primary port bean that delegates to the download-certificate use case.
         * Marked @Primary so Spring autowiring prefers this composite over the
         * individual use-case beans.
         */
        @Bean
        @org.springframework.context.annotation.Primary
        CertificateDistributionPort certificateDistributionPort(
                DownloadCertificateUseCase downloadCert,
                DownloadChainUseCase downloadChain) {
            // Return a composite that routes to the correct use case
            return new CertificateDistributionPort() {
                @Override
                public com.magrathea.trustengine.application.x509.distribution.DownloadCertificateResult downloadCertificate(
                        com.magrathea.trustengine.application.x509.distribution.DownloadCertificateCommand command) {
                    return downloadCert.downloadCertificate(command);
                }

                @Override
                public com.magrathea.trustengine.application.x509.distribution.DownloadChainResult downloadChain(
                        com.magrathea.trustengine.application.x509.distribution.DownloadChainCommand command) {
                    return downloadChain.downloadChain(command);
                }
            };
        }
    }
}
