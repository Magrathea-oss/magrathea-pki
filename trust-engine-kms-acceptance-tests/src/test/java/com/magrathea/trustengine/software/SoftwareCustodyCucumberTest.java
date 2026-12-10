package com.magrathea.trustengine.software;

import static io.cucumber.junit.platform.engine.Constants.FEATURES_PROPERTY_NAME;
import static io.cucumber.junit.platform.engine.Constants.FILTER_TAGS_PROPERTY_NAME;
import static io.cucumber.junit.platform.engine.Constants.GLUE_PROPERTY_NAME;

import org.junit.platform.suite.api.ConfigurationParameter;
import org.junit.platform.suite.api.IncludeEngines;
import org.junit.platform.suite.api.Suite;

@Suite
@IncludeEngines("cucumber")
@ConfigurationParameter(key = FEATURES_PROPERTY_NAME, value = "../features/platform/software-ca-production.feature")
@ConfigurationParameter(key = GLUE_PROPERTY_NAME, value = "com.magrathea.trustengine.software")
@ConfigurationParameter(key = FILTER_TAGS_PROPERTY_NAME, value = "@software-custody-admission or @software-custody-rotation")
@ConfigurationParameter(key = "cucumber.object-factory", value = "io.cucumber.core.backend.DefaultObjectFactory")
@ConfigurationParameter(key = "cucumber.plugin", value = "pretty, summary")
public class SoftwareCustodyCucumberTest {}
