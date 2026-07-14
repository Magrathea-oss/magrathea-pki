package com.magrathea.trustengine.apiadapter.kms.signing;

import static io.cucumber.junit.platform.engine.Constants.FEATURES_PROPERTY_NAME;
import static io.cucumber.junit.platform.engine.Constants.FILTER_TAGS_PROPERTY_NAME;
import static io.cucumber.junit.platform.engine.Constants.GLUE_PROPERTY_NAME;
import static io.cucumber.junit.platform.engine.Constants.PLUGIN_PROPERTY_NAME;

import org.junit.platform.suite.api.ConfigurationParameter;
import org.junit.platform.suite.api.IncludeEngines;
import org.junit.platform.suite.api.Suite;

@Suite
@IncludeEngines("cucumber")
@ConfigurationParameter(key = FEATURES_PROPERTY_NAME, value = "../features/kms/key-signing.feature")
@ConfigurationParameter(key = GLUE_PROPERTY_NAME, value = "com.magrathea.trustengine.apiadapter.kms")
@ConfigurationParameter(
        key = FILTER_TAGS_PROPERTY_NAME,
        value = "@REQ-KMS-SIGNING-001 or @REQ-KMS-SIGNING-002 or @REQ-KMS-SIGNING-003 or @REQ-KMS-SIGNING-004 or @REQ-KMS-SIGNING-005 or @REQ-KMS-SIGNING-006 or @REQ-KMS-SIGNING-007")
@ConfigurationParameter(key = PLUGIN_PROPERTY_NAME, value = "pretty, summary")
public class KmsKeySigningCucumberTest {
}
