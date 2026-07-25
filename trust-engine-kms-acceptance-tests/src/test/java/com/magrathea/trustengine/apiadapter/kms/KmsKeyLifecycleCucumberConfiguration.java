package com.magrathea.trustengine.apiadapter.kms;

import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditPort;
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
@ContextConfiguration(classes = KmsKeyLifecycleCucumberConfiguration.TestConfiguration.class)
public class KmsKeyLifecycleCucumberConfiguration {
    @Configuration
    static class TestConfiguration {
        @Bean
        Clock kmsClock() {
            return Clock.fixed(Instant.parse("2026-02-03T04:05:06Z"), ZoneOffset.UTC);
        }

        @Bean
        RecordingKeyAuditPort keyAuditPort() {
            return new RecordingKeyAuditPort();
        }

        @Bean
        TrustedCallerContext trustedCallerContext() {
            return new TrustedCallerContext();
        }

        @Bean
        AuditedSigningScenarioContext auditedSigningScenarioContext() {
            return new AuditedSigningScenarioContext();
        }
    }

    static final class AuditedSigningScenarioContext {
        private RuntimeException failure;
        private int providerInvocations;
        private boolean providerObservationActive;
        private Runnable durableStoreUnchangedAssertion;

        void recordFailure(RuntimeException failure) {
            this.failure = java.util.Objects.requireNonNull(failure, "failure");
        }

        RuntimeException requireFailure() {
            if (failure == null) {
                throw new IllegalStateException("Signing failure was not recorded");
            }
            return failure;
        }

        void beginProviderObservation() {
            providerInvocations = 0;
            providerObservationActive = true;
        }

        void providerInvoked() {
            if (!providerObservationActive) {
                throw new IllegalStateException("Signing provider observation was not started");
            }
            providerInvocations++;
        }

        int requireProviderInvocations() {
            if (!providerObservationActive) {
                throw new IllegalStateException("Signing provider observation was not started");
            }
            return providerInvocations;
        }

        void recordDurableStoreUnchangedAssertion(Runnable assertion) {
            durableStoreUnchangedAssertion = java.util.Objects.requireNonNull(assertion, "assertion");
        }

        void assertDurableStoresUnchanged() {
            if (durableStoreUnchangedAssertion == null) {
                throw new IllegalStateException("Durable-store evidence was not recorded");
            }
            durableStoreUnchangedAssertion.run();
        }
    }

    static final class TrustedCallerContext {
        private String callerIdentity;

        void supply(String callerIdentity) {
            this.callerIdentity = callerIdentity;
        }

        String requireCallerIdentity() {
            if (callerIdentity == null) {
                throw new IllegalStateException("Trusted caller identity was not supplied");
            }
            return callerIdentity;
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
