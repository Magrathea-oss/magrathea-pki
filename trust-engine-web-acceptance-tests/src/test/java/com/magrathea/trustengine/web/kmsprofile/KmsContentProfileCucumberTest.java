package com.magrathea.trustengine.web.kmsprofile;

import io.cucumber.junit.Cucumber;
import io.cucumber.junit.CucumberOptions;
import org.junit.runner.RunWith;

@RunWith(Cucumber.class)
@CucumberOptions(
        features = "../features/platform/cryptographic-operation-profiles.feature",
        glue = "com.magrathea.trustengine.web.kmsprofile",
        tags = "@kms-content-profile",
        plugin = {"pretty", "summary"},
        monochrome = true)
public class KmsContentProfileCucumberTest {
}
