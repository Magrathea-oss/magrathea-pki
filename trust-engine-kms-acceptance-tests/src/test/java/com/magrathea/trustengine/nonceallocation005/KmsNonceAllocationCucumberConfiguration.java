package com.magrathea.trustengine.nonceallocation005;

import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = KmsNonceAllocationCucumberConfiguration.TestConfiguration.class)
public final class KmsNonceAllocationCucumberConfiguration {
    @Configuration
    static class TestConfiguration {
    }
}
