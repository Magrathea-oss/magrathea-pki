package com.magrathea.trustengine.apiadapter.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuancePort;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuanceUseCase;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileRepositoryPort;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.JcaCertificateIssuanceAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.SigningService;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;
import io.cucumber.spring.CucumberContextConfiguration;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.SecureRandom;
import java.util.List;
import java.util.Optional;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = {CertificateIssuanceCucumberConfiguration.TestConfiguration.class})
public class CertificateIssuanceCucumberConfiguration {

    @Configuration
    static class TestConfiguration {

        private static final CertificateProfileId PROFILE_ID = new CertificateProfileId(
                "x509-profile-v1-sha256-d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee");

        @Bean
        TestEcKey testEcKey() throws Exception {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(256, SecureRandom.getInstanceStrong());
            KeyPair keyPair = kpg.generateKeyPair();
            return new TestEcKey(keyPair);
        }

        @Bean
        SigningService signingService(TestEcKey testEcKey) {
            return new SigningService() {
                @Override
                public byte[] sign(KeyHandle keyHandle, byte[] tbsCertDer, String algorithm) {
                    try {
                        Signature sig = Signature.getInstance("SHA256withECDSA");
                        sig.initSign(testEcKey.keyPair().getPrivate());
                        sig.update(tbsCertDer);
                        return sig.sign();
                    } catch (Exception e) {
                        throw new RuntimeException("Signing failed", e);
                    }
                }
            };
        }

        @Bean
        CertificateProfileRepositoryPort certificateProfileRepositoryPort() {
            return new CertificateProfileRepositoryPort() {
                @Override
                public Optional<CertificateProfile> findById(CertificateProfileId profileId) {
                    if (PROFILE_ID.equals(profileId)) {
                        return Optional.of(new CertificateProfile(
                                new SubjectTemplate("CN=Magrathea Root CA 2026,O=Magrathea PKI"),
                                List.of(SubjectPublicKeyProfile.EC_P256),
                                new ValidityDays(3650),
                                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                                List.of(),
                                new BasicConstraints(true, 2)));
                    }
                    return Optional.empty();
                }

                @Override
                public List<CertificateProfile> findAll() {
                    return List.of();
                }
            };
        }

        @Bean
        @Primary
        CertificateIssuancePort jcaCertificateIssuanceAdapter(
                CertificateProfileRepositoryPort profileRepository,
                SigningService signingService) {
            return new JcaCertificateIssuanceAdapter(profileRepository, signingService);
        }

        @Bean
        CertificateIssuanceUseCase certificateIssuanceUseCase(
                CertificateProfileRepositoryPort profileRepository,
                SigningService signingService) {
            return new CertificateIssuanceUseCase(profileRepository, signingService);
        }
    }

    record TestEcKey(KeyPair keyPair) {}
}
