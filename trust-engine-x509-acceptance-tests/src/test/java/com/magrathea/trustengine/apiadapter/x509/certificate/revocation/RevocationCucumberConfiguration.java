package com.magrathea.trustengine.apiadapter.x509.certificate.revocation;

import com.magrathea.trustengine.application.x509.certificate.revocation.CheckCertificateStatusUseCase;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlGenerationPort;
import com.magrathea.trustengine.application.x509.certificate.revocation.GenerateCrlUseCase;
import com.magrathea.trustengine.application.x509.certificate.revocation.OcspResponsePort;
import com.magrathea.trustengine.infrastructure.x509.certificate.revocation.inmemory.InMemoryRevocationRepository;
import com.magrathea.trustengine.infrastructure.x509.certificate.revocation.JcaCrlSigningAdapter;
import com.magrathea.trustengine.infrastructure.x509.certificate.revocation.JcaOcspSigningAdapter;
import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatus;
import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatusRepository;
import com.magrathea.trustengine.x509.certificate.revocation.CrlService;
import com.magrathea.trustengine.x509.certificate.revocation.CrlService.SigningFunction;
import com.magrathea.trustengine.x509.certificate.revocation.OcspService;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationRepository;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import io.cucumber.spring.CucumberContextConfiguration;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = {RevocationCucumberConfiguration.TestConfiguration.class})
public class RevocationCucumberConfiguration {

    public static final String ROOT_CA_ISSUER = "CN=Magrathea Root CA 2026,O=Magrathea PKI";
    public static final String INTERMEDIATE_CA_ISSUER = "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI";

    @Configuration
    static class TestConfiguration {

        @Bean
        KeyPair rootCaKeyPair() throws Exception {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(256, SecureRandom.getInstanceStrong());
            return kpg.generateKeyPair();
        }

        @Bean
        KeyPair intermediateCaKeyPair() throws Exception {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(256, SecureRandom.getInstanceStrong());
            return kpg.generateKeyPair();
        }

        @Bean
        RevocationRepository revocationRepository() {
            return new InMemoryRevocationRepository();
        }

        @Bean
        CertificateStatusRepository certificateStatusRepository() {
            return new InMemoryCertificateStatusRepository();
        }

        @Bean
        CrlService crlService(RevocationRepository revocationRepository) {
            return new CrlService(revocationRepository);
        }

        @Bean
        OcspService ocspService(CertificateStatusRepository certificateStatusRepository) {
            return new OcspService(certificateStatusRepository);
        }

        @Bean
        SigningFunction crlSigningFunction(KeyPair rootCaKeyPair) {
            return new JcaCrlSigningAdapter(rootCaKeyPair.getPrivate(), "SHA256withECDSA");
        }

        @Bean
        OcspService.SigningFunction ocspSigningFunction(KeyPair rootCaKeyPair) {
            return new JcaOcspSigningAdapter(rootCaKeyPair.getPrivate(), "SHA256withECDSA");
        }

        @Bean
        CrlGenerationPort crlGenerationPort(
                CrlService crlService,
                SigningFunction crlSigningFunction) {
            return new GenerateCrlUseCase(crlService, crlSigningFunction);
        }

        @Bean
        OcspResponsePort ocspResponsePort(
                OcspService ocspService,
                OcspService.SigningFunction ocspSigningFunction) {
            return new CheckCertificateStatusUseCase(ocspService, ocspSigningFunction);
        }
    }

    /**
     * In-memory implementation of {@link CertificateStatusRepository} for testing.
     */
    static final class InMemoryCertificateStatusRepository implements CertificateStatusRepository {

        private final Map<String, CertificateStatus> statusMap = new HashMap<>();

        void register(String serialNumber, CertificateStatus status) {
            statusMap.put(serialNumber, status);
        }

        void registerGood(String serialNumber) {
            statusMap.put(serialNumber, new CertificateStatus(
                    serialNumber, CertificateStatus.CertificateStatusValue.GOOD, Optional.empty()));
        }

        void registerRevoked(String serialNumber, RevocationReason reason) {
            statusMap.put(serialNumber, new CertificateStatus(
                    serialNumber,
                    CertificateStatus.CertificateStatusValue.REVOKED,
                    Optional.of(reason)));
        }

        void registerUnknown(String serialNumber) {
            statusMap.put(serialNumber, new CertificateStatus(
                    serialNumber, CertificateStatus.CertificateStatusValue.UNKNOWN, Optional.empty()));
        }

        void clear() {
            statusMap.clear();
        }

        @Override
        public Optional<CertificateStatus> findBySerialNumber(String serialNumber) {
            return Optional.ofNullable(statusMap.get(serialNumber));
        }
    }
}
