package com.magrathea.trustengine.apiadapter.kms;

import static io.cucumber.junit.platform.engine.Constants.FEATURES_PROPERTY_NAME;
import static io.cucumber.junit.platform.engine.Constants.FILTER_TAGS_PROPERTY_NAME;
import static io.cucumber.junit.platform.engine.Constants.GLUE_PROPERTY_NAME;
import static io.cucumber.junit.platform.engine.Constants.PLUGIN_PROPERTY_NAME;

import org.junit.platform.suite.api.ConfigurationParameter;
import org.junit.platform.suite.api.IncludeEngines;
import org.junit.platform.suite.api.Suite;

@Suite
@IncludeEngines("cucumber")
@ConfigurationParameter(key = FEATURES_PROPERTY_NAME, value = "../features/kms/restricted-plaintext-custody.feature")
@ConfigurationParameter(key = GLUE_PROPERTY_NAME, value = "com.magrathea.trustengine.apiadapter.kms")
@ConfigurationParameter(
        key = FILTER_TAGS_PROPERTY_NAME,
        value = "@REQ-KMS-PLAINTEXT-CUSTODY-001 or @REQ-KMS-PLAINTEXT-CUSTODY-002 or @REQ-KMS-PLAINTEXT-CUSTODY-003 or @REQ-KMS-PLAINTEXT-CUSTODY-004 or @REQ-KMS-PLAINTEXT-CUSTODY-005 or @REQ-KMS-PLAINTEXT-CUSTODY-006 or @REQ-KMS-PLAINTEXT-CUSTODY-007 or @REQ-KMS-PLAINTEXT-CUSTODY-008 or @REQ-KMS-PLAINTEXT-CUSTODY-009 or @REQ-KMS-PLAINTEXT-CUSTODY-010 or @REQ-KMS-PLAINTEXT-CUSTODY-011 or @REQ-KMS-PLAINTEXT-CUSTODY-012 or @REQ-KMS-PLAINTEXT-CUSTODY-013 or @REQ-KMS-PLAINTEXT-CUSTODY-014 or @REQ-KMS-PLAINTEXT-CUSTODY-015 or @REQ-KMS-PLAINTEXT-CUSTODY-016")
@ConfigurationParameter(key = PLUGIN_PROPERTY_NAME, value = "pretty, summary")
public class RestrictedPlaintextCustodyCucumberTest {
}
