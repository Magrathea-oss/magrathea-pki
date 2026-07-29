package com.magrathea.trustengine.apiadapter.kms.key.importing;

import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditPort;
import com.magrathea.trustengine.application.kms.key.importing.ImportKeyUseCase;
import com.magrathea.trustengine.application.kms.key.importing.KeyImportPort;
import com.magrathea.trustengine.infrastructure.kms.key.importing.inmemory.InMemoryKeyImportRepository;
import com.magrathea.trustengine.infrastructure.kms.key.importing.JcaKeyImportAdapter;
import com.magrathea.trustengine.kms.key.importing.KeyImportParserPort;
import com.magrathea.trustengine.kms.key.importing.KeyImportRepository;
import com.magrathea.trustengine.kms.key.importing.KeyImportService;
import io.cucumber.spring.CucumberContextConfiguration;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = KeyImportCucumberConfiguration.TestConfiguration.class)
public class KeyImportCucumberConfiguration {

    @Configuration
    static class TestConfiguration {

        @Bean
        KeyImportRepository keyImportRepository() {
            return new InMemoryKeyImportRepository();
        }

        @Bean
        KeyImportParserPort keyImportParserPort() {
            return new JcaKeyImportAdapter();
        }

        @Bean
        KeyImportService keyImportService(
                KeyImportParserPort parser,
                KeyImportRepository repository) {
            return new KeyImportService(parser, repository);
        }

        @Bean
        ImportKeyUseCase importKeyUseCase(
                KeyImportService keyImportService,
                RecordingKeyAuditPort auditPort) {
            return new ImportKeyUseCase(keyImportService, auditPort);
        }

        /**
         * Primary port bean that delegates to the import-key use case.
         * Marked @Primary so Spring autowiring prefers this composite over the
         * individual use-case bean.
         */
        @Bean
        @Primary
        KeyImportPort keyImportPort(
                ImportKeyUseCase importKeyUseCase) {
            return importKeyUseCase::importKey;
        }

        @Bean
        RecordingKeyAuditPort keyAuditPort() {
            return new RecordingKeyAuditPort();
        }

        @Bean
        Clock kmsClock() {
            return Clock.fixed(Instant.parse("2026-02-03T04:05:06Z"), ZoneOffset.UTC);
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

        void reset() {
            events.clear();
        }
    }
}
