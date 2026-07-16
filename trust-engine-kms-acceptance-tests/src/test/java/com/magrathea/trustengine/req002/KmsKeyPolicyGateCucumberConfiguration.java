package com.magrathea.trustengine.req002;

import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = KmsKeyPolicyGateCucumberConfiguration.TestConfiguration.class)
public class KmsKeyPolicyGateCucumberConfiguration {
    @Configuration
    static class TestConfiguration {
    }
}
