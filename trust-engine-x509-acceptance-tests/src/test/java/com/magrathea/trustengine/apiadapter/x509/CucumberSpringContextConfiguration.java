package com.magrathea.trustengine.apiadapter.x509;

import com.magrathea.trustengine.application.x509.profile.AdmitCertificateProfileForIdentityFormationUseCase;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileContentLoaderPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIntegrityActorProviderPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIntegrityFailureAuditEvent;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIntegrityFailureAuditPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileYamlAdmissionPort;
import com.magrathea.trustengine.application.x509.profile.ValidateApprovedCertificateProfileManifestEntryUseCase;
import com.magrathea.trustengine.application.x509.profile.VerifyApprovedCertificateProfileIntegrityUseCase;
import com.magrathea.trustengine.infrastructure.x509.profile.SnakeYamlCertificateProfileAdmissionAdapter;
import io.cucumber.spring.CucumberContextConfiguration;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = {CucumberSpringContextConfiguration.TestConfiguration.class, com.magrathea.trustengine.apiadapter.x509.deployment.policy.DeploymentPolicySnapshotsCucumberConfiguration.TestConfiguration.class})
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
        Clock certificateProfileIntegrityClock() {
            return Clock.fixed(Instant.parse("2026-07-12T10:15:30Z"), ZoneOffset.UTC);
        }

        @Bean
        CertificateProfileIntegrityActorProviderPort certificateProfileIntegrityActorProvider() {
            return () -> "system:certificate-profile-integrity-verifier";
        }

        @Bean
        SpyCertificateProfileIntegrityFailureAuditPort spyCertificateProfileIntegrityFailureAuditPort() {
            return new SpyCertificateProfileIntegrityFailureAuditPort();
        }

        @Bean
        VerifyApprovedCertificateProfileIntegrityUseCase verifyApprovedCertificateProfileIntegrityUseCase(
                CertificateProfileYamlAdmissionPort admissionPort,
                SpyCertificateProfileIntegrityFailureAuditPort auditPort,
                Clock certificateProfileIntegrityClock,
                CertificateProfileIntegrityActorProviderPort actorProvider) {
            return new VerifyApprovedCertificateProfileIntegrityUseCase(
                    admissionPort, auditPort, certificateProfileIntegrityClock, actorProvider);
        }

        @Bean
        SpyCertificateProfileContentLoader spyCertificateProfileContentLoader() {
            return new SpyCertificateProfileContentLoader();
        }

        @Bean
        ValidateApprovedCertificateProfileManifestEntryUseCase validateApprovedCertificateProfileManifestEntryUseCase(
                CertificateProfileContentLoaderPort contentLoader,
                VerifyApprovedCertificateProfileIntegrityUseCase verificationUseCase) {
            return new ValidateApprovedCertificateProfileManifestEntryUseCase(
                    contentLoader, verificationUseCase);
        }
    }

    static final class SpyCertificateProfileIntegrityFailureAuditPort
            implements CertificateProfileIntegrityFailureAuditPort {
        private final List<CertificateProfileIntegrityFailureAuditEvent> events = new ArrayList<>();

        @Override
        public void record(CertificateProfileIntegrityFailureAuditEvent event) {
            events.add(event);
        }

        List<CertificateProfileIntegrityFailureAuditEvent> events() {
            return List.copyOf(events);
        }

        void reset() {
            events.clear();
        }
    }

    static final class SpyCertificateProfileContentLoader implements CertificateProfileContentLoaderPort {
        private int loadCount;

        @Override
        public byte[] load(String profilePath) {
            loadCount++;
            throw new UnsupportedOperationException("Profile loading is not exercised by REQ-014");
        }

        int loadCount() {
            return loadCount;
        }
    }
}
