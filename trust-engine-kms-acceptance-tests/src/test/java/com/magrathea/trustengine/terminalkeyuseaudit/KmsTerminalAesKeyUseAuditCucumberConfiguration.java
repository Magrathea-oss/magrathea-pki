package com.magrathea.trustengine.terminalkeyuseaudit;

import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = KmsTerminalAesKeyUseAuditCucumberConfiguration.TestConfiguration.class)
public final class KmsTerminalAesKeyUseAuditCucumberConfiguration {
    @Configuration
    static class TestConfiguration {
    }
}
