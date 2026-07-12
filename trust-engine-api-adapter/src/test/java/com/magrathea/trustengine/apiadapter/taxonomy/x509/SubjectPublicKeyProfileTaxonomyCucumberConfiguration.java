package com.magrathea.trustengine.apiadapter.taxonomy.x509;

import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = SubjectPublicKeyProfileTaxonomyCucumberConfiguration.TestConfiguration.class)
public class SubjectPublicKeyProfileTaxonomyCucumberConfiguration {
    @Configuration
    static class TestConfiguration {
    }
}
