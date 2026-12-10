package com.magrathea.trustengine.apiadapter.lifecycle.x509;

import com.magrathea.trustengine.application.x509.profile.CertificateProfileLifecycleEventIdGeneratorPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileLifecycleStateTokenParserPort;
import com.magrathea.trustengine.infrastructure.x509.profile.StrictCertificateProfileLifecycleStateTokenParserAdapter;
import com.magrathea.trustengine.application.x509.profile.RegisterCertificateProfileLifecycleChangeUseCase;
import io.cucumber.spring.CucumberContextConfiguration;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicLong;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = CertificateProfileLifecycleCucumberConfiguration.TestConfiguration.class)
public class CertificateProfileLifecycleCucumberConfiguration {
    @Configuration
    static class TestConfiguration {
        @Bean
        CertificateProfileLifecycleStateTokenParserPort certificateProfileLifecycleStateTokenParserPort() {
            return new StrictCertificateProfileLifecycleStateTokenParserAdapter();
        }

        @Bean
        Clock certificateProfileLifecycleClock() {
            return Clock.fixed(Instant.parse("2026-01-15T10:15:30Z"), ZoneOffset.UTC);
        }

        @Bean
        IncrementingEventIdGenerator certificateProfileLifecycleEventIdGenerator() {
            return new IncrementingEventIdGenerator();
        }

        @Bean
        RegisterCertificateProfileLifecycleChangeUseCase registerCertificateProfileLifecycleChangeUseCase(
                CertificateProfileLifecycleEventIdGeneratorPort eventIdGenerator,
                Clock certificateProfileLifecycleClock) {
            return new RegisterCertificateProfileLifecycleChangeUseCase(
                    eventIdGenerator, certificateProfileLifecycleClock);
        }
    }

    static final class IncrementingEventIdGenerator implements CertificateProfileLifecycleEventIdGeneratorPort {
        private final AtomicLong sequence = new AtomicLong();

        @Override
        public String nextEventId() {
            return "event-profile-registered-2026-%04d".formatted(sequence.incrementAndGet());
        }
    }
}
