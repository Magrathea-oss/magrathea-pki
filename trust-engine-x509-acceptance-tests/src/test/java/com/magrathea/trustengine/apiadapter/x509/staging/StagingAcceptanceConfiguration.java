package com.magrathea.trustengine.apiadapter.x509.staging;

import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = StagingAcceptanceConfiguration.TestConfiguration.class)
public final class StagingAcceptanceConfiguration {
    @Configuration(proxyBeanMethods = false)
    static class TestConfiguration {
    }
}
