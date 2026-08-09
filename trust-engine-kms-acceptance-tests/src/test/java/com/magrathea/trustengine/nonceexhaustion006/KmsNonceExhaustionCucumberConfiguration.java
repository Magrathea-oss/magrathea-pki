package com.magrathea.trustengine.nonceexhaustion006;

import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = KmsNonceExhaustionCucumberConfiguration.TestConfiguration.class)
public final class KmsNonceExhaustionCucumberConfiguration {
    @Configuration
    static class TestConfiguration {
    }
}
