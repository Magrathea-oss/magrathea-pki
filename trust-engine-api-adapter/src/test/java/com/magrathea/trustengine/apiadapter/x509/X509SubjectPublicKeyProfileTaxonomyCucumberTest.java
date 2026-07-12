package com.magrathea.trustengine.apiadapter.x509;

import static io.cucumber.junit.platform.engine.Constants.FEATURES_PROPERTY_NAME;
import static io.cucumber.junit.platform.engine.Constants.FILTER_TAGS_PROPERTY_NAME;
import static io.cucumber.junit.platform.engine.Constants.GLUE_PROPERTY_NAME;
import static io.cucumber.junit.platform.engine.Constants.PLUGIN_PROPERTY_NAME;

import org.junit.platform.suite.api.ConfigurationParameter;
import org.junit.platform.suite.api.IncludeEngines;
import org.junit.platform.suite.api.Suite;

@Suite
@IncludeEngines("cucumber")
@ConfigurationParameter(key = FEATURES_PROPERTY_NAME, value = "../features/x509/subject-public-key-profile-taxonomy.feature")
@ConfigurationParameter(key = GLUE_PROPERTY_NAME, value = "com.magrathea.trustengine.apiadapter.taxonomy.x509")
@ConfigurationParameter(
        key = FILTER_TAGS_PROPERTY_NAME,
        value = "@implemented-and-validated or @req-x509-subject-public-key-profile-004")
@ConfigurationParameter(key = PLUGIN_PROPERTY_NAME, value = "pretty, summary")
public class X509SubjectPublicKeyProfileTaxonomyCucumberTest {
}
