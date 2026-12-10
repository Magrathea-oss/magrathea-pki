package com.magrathea.trustengine.apiadapter.x509.integrityctx;

import com.magrathea.trustengine.application.x509.profile.AdmitCertificateProfileForIdentityFormationUseCase;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileContentLoaderPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileEncoderPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIdentityPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileLifecycleStateTokenParserPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIntegrityActorProviderPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIntegrityFailureAuditEvent;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIntegrityFailureAuditPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileYamlAdmissionPort;
import com.magrathea.trustengine.application.x509.profile.ValidateApprovedCertificateProfileManifestEntryUseCase;
import com.magrathea.trustengine.application.x509.profile.VerifyApprovedCertificateProfileIntegrityUseCase;
import com.magrathea.trustengine.infrastructure.x509.profile.JacksonCertificateProfileEncoder;
import com.magrathea.trustengine.infrastructure.x509.profile.Sha256CertificateProfileIdentityAdapter;
import com.magrathea.trustengine.infrastructure.x509.profile.StrictCertificateProfileLifecycleStateTokenParserAdapter;
import com.magrathea.trustengine.infrastructure.x509.profile.SnakeYamlCertificateProfileAdmissionAdapter;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import org.springframework.context.annotation.Bean;
import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = CucumberSpringContextConfiguration.TestConfiguration.class)
public class CucumberSpringContextConfiguration {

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
        CertificateProfileLifecycleStateTokenParserPort certificateProfileLifecycleStateTokenParserPort() {
            return new StrictCertificateProfileLifecycleStateTokenParserAdapter();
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
                VerifyApprovedCertificateProfileIntegrityUseCase verificationUseCase,
                CertificateProfileLifecycleStateTokenParserPort lifecycleStateTokenParser) {
            return new ValidateApprovedCertificateProfileManifestEntryUseCase(
                    contentLoader, verificationUseCase, lifecycleStateTokenParser);
        }
    }

    public static final class SpyCertificateProfileIntegrityFailureAuditPort
            implements CertificateProfileIntegrityFailureAuditPort {
        private final List<CertificateProfileIntegrityFailureAuditEvent> events = new ArrayList<>();

        @Override
        public void record(CertificateProfileIntegrityFailureAuditEvent event) {
            events.add(event);
        }

        public List<CertificateProfileIntegrityFailureAuditEvent> events() {
            return List.copyOf(events);
        }

        public void reset() {
            events.clear();
        }
    }

    public static final class SpyCertificateProfileContentLoader implements CertificateProfileContentLoaderPort {
        private int loadCount;

        @Override
        public byte[] load(String profilePath) {
            loadCount++;
            throw new UnsupportedOperationException("Profile loading is not exercised by REQ-014");
        }

        public int loadCount() {
            return loadCount;
        }
    }
}
