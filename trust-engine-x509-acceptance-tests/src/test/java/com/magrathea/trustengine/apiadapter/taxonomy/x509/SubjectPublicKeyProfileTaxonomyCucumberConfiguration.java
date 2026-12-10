package com.magrathea.trustengine.apiadapter.taxonomy.x509;

import com.magrathea.trustengine.application.x509.profile.AdmitCertificateProfileForIdentityFormationUseCase;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileEncoderPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIdentityPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileYamlAdmissionPort;
import com.magrathea.trustengine.infrastructure.x509.profile.JacksonCertificateProfileEncoder;
import com.magrathea.trustengine.infrastructure.x509.profile.Sha256CertificateProfileIdentityAdapter;
import com.magrathea.trustengine.infrastructure.x509.profile.SnakeYamlCertificateProfileAdmissionAdapter;
import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = SubjectPublicKeyProfileTaxonomyCucumberConfiguration.TestConfiguration.class)
public class SubjectPublicKeyProfileTaxonomyCucumberConfiguration {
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
        CertificateProfileYamlAdmissionPort certificateProfileYamlAdmissionPort(
                CertificateProfileEncoderPort encoderPort,
                CertificateProfileIdentityPort identityPort) {
            return new SnakeYamlCertificateProfileAdmissionAdapter(encoderPort, identityPort);
        }

        @Bean
        AdmitCertificateProfileForIdentityFormationUseCase admitCertificateProfileForIdentityFormationUseCase(
                CertificateProfileYamlAdmissionPort admissionPort) {
            return new AdmitCertificateProfileForIdentityFormationUseCase(admissionPort);
        }
    }
}
