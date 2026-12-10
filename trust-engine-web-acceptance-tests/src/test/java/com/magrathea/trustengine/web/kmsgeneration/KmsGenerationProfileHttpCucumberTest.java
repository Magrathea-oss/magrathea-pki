package com.magrathea.trustengine.web.kmsgeneration;

import io.cucumber.junit.Cucumber;
import io.cucumber.junit.CucumberOptions;
import org.junit.runner.RunWith;

@RunWith(Cucumber.class)
@CucumberOptions(
        features = "../features/kms/key-base-profiles.feature",
        glue = "com.magrathea.trustengine.web.kmsgeneration",
        tags = "@key-base-profile-http",
        plugin = {"pretty", "summary"},
        monochrome = true)
public class KmsGenerationProfileHttpCucumberTest {
}
