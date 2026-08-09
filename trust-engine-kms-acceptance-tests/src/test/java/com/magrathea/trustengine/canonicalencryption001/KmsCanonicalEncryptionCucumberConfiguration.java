package com.magrathea.trustengine.canonicalencryption001;

import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = KmsCanonicalEncryptionCucumberConfiguration.TestConfiguration.class)
public final class KmsCanonicalEncryptionCucumberConfiguration {
    @Configuration
    static class TestConfiguration {
    }
}
