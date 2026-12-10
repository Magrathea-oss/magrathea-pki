package com.magrathea.trustengine.apiadapter.x509.profilecatalog;

import com.magrathea.trustengine.application.x509.profile.CertificateProfileEncoderPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIdentityPort;
import com.magrathea.trustengine.application.x509.profile.ListCertificateProfilesUseCase;
import com.magrathea.trustengine.infrastructure.x509.profile.JacksonCertificateProfileEncoder;
import com.magrathea.trustengine.infrastructure.x509.profile.Sha256CertificateProfileIdentityAdapter;
import com.magrathea.trustengine.infrastructure.x509.profile.SnakeYamlCertificateProfileAdmissionAdapter;
import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = CertificateProfileCatalogCucumberConfiguration.TestConfiguration.class)
public class CertificateProfileCatalogCucumberConfiguration {

    @Configuration
    static class TestConfiguration {
        @Bean
        CertificateProfileEncoderPort certificateProfileEncoderPort() {
            return new JacksonCertificateProfileEncoder();
        }

        @Bean
        CertificateProfileIdentityPort certificateProfileIdentityPort() {
            return new Sha256CertificateProfileIdentityAdapter();
        }

        @Bean
        SnakeYamlCertificateProfileAdmissionAdapter profileCatalogAdapter(
                CertificateProfileEncoderPort encoderPort,
                CertificateProfileIdentityPort identityPort) {
            return new SnakeYamlCertificateProfileAdmissionAdapter(encoderPort, identityPort);
        }

        @Bean
        ListCertificateProfilesUseCase listCertificateProfilesUseCase(
                SnakeYamlCertificateProfileAdmissionAdapter profileCatalogAdapter,
                CertificateProfileEncoderPort encoderPort,
                CertificateProfileIdentityPort identityPort) {
            return new ListCertificateProfilesUseCase(
                    profileCatalogAdapter, encoderPort, identityPort);
        }
    }
}
