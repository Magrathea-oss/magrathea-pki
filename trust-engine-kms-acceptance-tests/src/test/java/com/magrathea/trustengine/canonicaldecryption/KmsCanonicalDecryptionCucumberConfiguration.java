package com.magrathea.trustengine.canonicaldecryption;

import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = KmsCanonicalDecryptionCucumberConfiguration.TestConfiguration.class)
public final class KmsCanonicalDecryptionCucumberConfiguration {
    @Configuration
    static class TestConfiguration {
    }
}
