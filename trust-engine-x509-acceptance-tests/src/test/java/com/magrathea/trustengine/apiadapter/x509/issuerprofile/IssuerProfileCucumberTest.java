package com.magrathea.trustengine.apiadapter.x509.issuerprofile;

import static io.cucumber.junit.platform.engine.Constants.FEATURES_PROPERTY_NAME;
import static io.cucumber.junit.platform.engine.Constants.FILTER_TAGS_PROPERTY_NAME;
import static io.cucumber.junit.platform.engine.Constants.GLUE_PROPERTY_NAME;
import static io.cucumber.junit.platform.engine.Constants.PLUGIN_PROPERTY_NAME;

import org.junit.platform.suite.api.ConfigurationParameter;
import org.junit.platform.suite.api.IncludeEngines;
import org.junit.platform.suite.api.Suite;

@Suite
@IncludeEngines("cucumber")
@ConfigurationParameter(key = FEATURES_PROPERTY_NAME, value = "../features/platform/cryptographic-operation-profiles.feature")
@ConfigurationParameter(key = GLUE_PROPERTY_NAME, value = "com.magrathea.trustengine.apiadapter.x509.issuerprofile")
@ConfigurationParameter(key = FILTER_TAGS_PROPERTY_NAME, value = "@issuer-profile-admission")
@ConfigurationParameter(key = PLUGIN_PROPERTY_NAME, value = "pretty, summary")
@ConfigurationParameter(key = "cucumber.object-factory", value = "io.cucumber.core.backend.DefaultObjectFactory")
public class IssuerProfileCucumberTest {
}
