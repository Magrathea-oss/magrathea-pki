package com.magrathea.trustengine.lifecycle008;

import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = KmsAesLifecycleBoundariesCucumberConfiguration.TestConfiguration.class)
public class KmsAesLifecycleBoundariesCucumberConfiguration {
    @Configuration
    static class TestConfiguration {
    }
}
