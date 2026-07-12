package com.magrathea.trustengine.apiadapter.x509;

import com.magrathea.trustengine.application.x509.profile.AdmitCertificateProfileForIdentityFormationUseCase;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileYamlAdmissionPort;
import com.magrathea.trustengine.application.x509.profile.VerifyApprovedCertificateProfileIntegrityUseCase;
import com.magrathea.trustengine.infrastructure.x509.profile.SnakeYamlCertificateProfileAdmissionAdapter;
import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = CucumberSpringContextConfiguration.TestConfiguration.class)
public class CucumberSpringContextConfiguration {
    @Configuration
    static class TestConfiguration {
        @Bean
        CertificateProfileYamlAdmissionPort certificateProfileYamlAdmissionPort() {
            return new SnakeYamlCertificateProfileAdmissionAdapter();
        }

        @Bean
        AdmitCertificateProfileForIdentityFormationUseCase admitCertificateProfileForIdentityFormationUseCase(
                CertificateProfileYamlAdmissionPort admissionPort) {
            return new AdmitCertificateProfileForIdentityFormationUseCase(admissionPort);
        }

        @Bean
        VerifyApprovedCertificateProfileIntegrityUseCase verifyApprovedCertificateProfileIntegrityUseCase(
                CertificateProfileYamlAdmissionPort admissionPort) {
            return new VerifyApprovedCertificateProfileIntegrityUseCase(admissionPort);
        }
    }
}
