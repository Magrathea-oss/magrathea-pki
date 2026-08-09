package com.magrathea.trustengine.decryptionfailure004;

import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = KmsDecryptionFailureCucumberConfiguration.TestConfiguration.class)
public final class KmsDecryptionFailureCucumberConfiguration {
    @Configuration
    static class TestConfiguration {
    }
}
