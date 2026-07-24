package com.magrathea.trustengine.web.acceptance;

import io.cucumber.junit.Cucumber;
import io.cucumber.junit.CucumberOptions;
import org.junit.runner.RunWith;

@RunWith(Cucumber.class)
@CucumberOptions(
    features = "../features/platform/product-delivery-variants.feature",
    glue = "com.magrathea.trustengine.web.acceptance",
    tags = "@web-acceptance",
    plugin = {"pretty", "summary"},
    monochrome = true
)
public class WebAcceptanceTest {
}
