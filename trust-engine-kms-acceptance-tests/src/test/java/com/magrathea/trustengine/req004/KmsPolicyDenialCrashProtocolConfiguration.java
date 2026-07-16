package com.magrathea.trustengine.req004;

import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = KmsPolicyDenialCrashProtocolConfiguration.TestConfiguration.class)
public final class KmsPolicyDenialCrashProtocolConfiguration {
    @Configuration
    static class TestConfiguration {
    }
}
