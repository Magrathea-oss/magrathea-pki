package com.magrathea.trustengine.initialrequesttime;

import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(
        classes = KmsSigningInitialRequestTimeCucumberConfiguration.TestConfiguration.class)
public final class KmsSigningInitialRequestTimeCucumberConfiguration {
    @Configuration
    static class TestConfiguration {
    }
}
