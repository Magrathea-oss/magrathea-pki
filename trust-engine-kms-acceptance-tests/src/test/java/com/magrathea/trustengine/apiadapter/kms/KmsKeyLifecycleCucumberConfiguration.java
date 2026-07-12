package com.magrathea.trustengine.apiadapter.kms;

import com.magrathea.trustengine.application.kms.key.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.key.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.key.KeyAuditPort;
import com.magrathea.trustengine.infrastructure.kms.key.PlainFileKeyStoreAdapter;
import io.cucumber.spring.CucumberContextConfiguration;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = KmsKeyLifecycleCucumberConfiguration.TestConfiguration.class)
public class KmsKeyLifecycleCucumberConfiguration {
    @Configuration
    static class TestConfiguration {
        @Bean
        Clock kmsClock() {
            return Clock.fixed(Instant.parse("2026-02-03T04:05:06Z"), ZoneOffset.UTC);
        }

        @Bean
        Path restrictedPlainFileCustodyDirectory() throws IOException {
            return Files.createTempDirectory("magrathea-restricted-plain-key-custody-");
        }

        @Bean
        PlainFileKeyStoreAdapter plainFileKeyStoreAdapter(Path restrictedPlainFileCustodyDirectory) {
            return new PlainFileKeyStoreAdapter(restrictedPlainFileCustodyDirectory);
        }

        @Bean
        RecordingKeyAuditPort keyAuditPort() {
            return new RecordingKeyAuditPort();
        }

        @Bean
        GenerateKeyUseCase generateKeyUseCase(
                PlainFileKeyStoreAdapter custodyPort,
                RecordingKeyAuditPort auditPort,
                Clock kmsClock) {
            return new GenerateKeyUseCase(custodyPort, auditPort, kmsClock);
        }
    }

    static final class RecordingKeyAuditPort implements KeyAuditPort {
        private final List<KeyAuditEvent> events = new ArrayList<>();

        @Override
        public void record(KeyAuditEvent event) {
            events.add(event);
        }

        List<KeyAuditEvent> events() {
            return List.copyOf(events);
        }
    }
}
