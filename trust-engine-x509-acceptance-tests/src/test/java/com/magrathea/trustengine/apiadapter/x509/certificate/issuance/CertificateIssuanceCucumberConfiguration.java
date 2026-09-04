package com.magrathea.trustengine.apiadapter.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateDerEncoder;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuancePort;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuanceUseCase;
import com.magrathea.trustengine.application.x509.certificate.issuance.TbsDerEncoderPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileRepositoryPort;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.BouncyCastleCertificateDerEncoder;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.BouncyCastleTbsDerEncoder;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.JcaCertificateIssuanceAdapter;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.SynchronousTbsDerEncoderAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import com.magrathea.trustengine.x509.certificate.issuance.SigningService;
import com.magrathea.trustengine.x509.certificate.issuance.TbsDerEncoder;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;
import io.cucumber.spring.CucumberContextConfiguration;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = {CertificateIssuanceCucumberConfiguration.TestConfiguration.class})
public class CertificateIssuanceCucumberConfiguration {

    public static final CertificateProfileId TLS_SERVER_PROFILE_ID = new CertificateProfileId(
            "x509-profile-v1-sha256-d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee");
    public static final CertificateProfileId INTERMEDIATE_CA_PROFILE_ID = new CertificateProfileId(
            "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
    public static final KeyHandle ROOT_CA_KEY_HANDLE = new KeyHandle("root-ca-key-001");
    public static final KeyHandle INTERMEDIATE_CA_KEY_HANDLE = new KeyHandle("intermediate-ca-key-001");
    public static final String ROOT_CA_SUBJECT = "CN=Magrathea Root CA 2026,O=Magrathea PKI";
    public static final String INTERMEDIATE_CA_SUBJECT = "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI";
    public static final String END_ENTITY_SUBJECT = "CN=www.example.test,O=Example PKI";

    @Configuration
    static class TestConfiguration {

        @Bean
        TestEcKey testEcKey() throws Exception {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(256, SecureRandom.getInstanceStrong());
            KeyPair keyPair = kpg.generateKeyPair();
            return new TestEcKey(keyPair);
        }

        @Bean
        KeyPair intermediateCaKeyPair() throws Exception {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(256, SecureRandom.getInstanceStrong());
            return kpg.generateKeyPair();
        }

        @Bean
        KeyPair endEntityKeyPair() throws Exception {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(256, SecureRandom.getInstanceStrong());
            return kpg.generateKeyPair();
        }

        @Bean
        SigningService signingService(TestEcKey testEcKey, KeyPair intermediateCaKeyPair) {
            Map<KeyHandle, KeyPair> keyMap = Map.of(
                    ROOT_CA_KEY_HANDLE, testEcKey.keyPair(),
                    INTERMEDIATE_CA_KEY_HANDLE, intermediateCaKeyPair);
            return new SigningService() {
                @Override
                public byte[] sign(SigningKeyReference keyReference, byte[] tbsCertDer, String algorithm) {
                    KeyPair keyPair = keyMap.get(new KeyHandle(keyReference.value()));
                    if (keyPair == null) {
                        throw new IllegalArgumentException(
                                "Unknown key handle: " + keyReference.value());
                    }
                    try {
                        Signature sig = Signature.getInstance("SHA256withECDSA");
                        sig.initSign(keyPair.getPrivate());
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
            return new TestProfileRepository();
        }

        @Bean
        CertificateDerEncoder certificateDerEncoder() {
            return new BouncyCastleCertificateDerEncoder();
        }

        @Bean
        TbsDerEncoderPort bouncyCastleTbsDerEncoder() {
            return new BouncyCastleTbsDerEncoder();
        }

        @Bean
        TbsDerEncoder synchronousTbsDerEncoder(TbsDerEncoderPort tbsDerEncoderPort) {
            return new SynchronousTbsDerEncoderAdapter(tbsDerEncoderPort);
        }

        @Bean
        @Primary
        CertificateIssuancePort jcaCertificateIssuanceAdapter(
                CertificateProfileRepositoryPort profileRepository,
                TbsDerEncoder tbsDerEncoder,
                SigningService signingService) {
            return new JcaCertificateIssuanceAdapter(
                    profileRepository, tbsDerEncoder, signingService);
        }

        @Bean
        CertificateIssuanceUseCase certificateIssuanceUseCase(
                CertificateProfileRepositoryPort profileRepository,
                TbsDerEncoder tbsDerEncoder,
                SigningService signingService) {
            return new CertificateIssuanceUseCase(
                    profileRepository, tbsDerEncoder, signingService);
        }
    }

    record TestEcKey(KeyPair keyPair) {}

    static class TestProfileRepository implements CertificateProfileRepositoryPort {
        private final Map<CertificateProfileId, CertificateProfile> profiles = new HashMap<>();

        void register(CertificateProfileId id, CertificateProfile profile) {
            profiles.put(id, profile);
        }

        void clear() {
            profiles.clear();
        }

        @Override
        public Optional<CertificateProfile> findById(CertificateProfileId profileId) {
            return Optional.ofNullable(profiles.get(profileId));
        }

        @Override
        public List<CertificateProfile> findAll() {
            return List.copyOf(profiles.values());
        }
    }
}
