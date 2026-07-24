package com.magrathea.trustengine.application.x509.deployment.policy;

/**
 * Stable codes for deployment-policy admission rejection.
 */
public enum DeploymentPolicyAdmissionFailureCode {
    EXPLICIT_NULL,
    UNKNOWN_FIELD,
    INVALID_YAML,
    DUPLICATE_MAPPING_KEY,
    DUPLICATE_SET_MEMBER,
    UNKNOWN_ALGORITHM_TOKEN,
    UNKNOWN_VALIDATOR,
    INCOMPATIBLE_CATALOG_VERSION,
    UNKNOWN_PARAMETER,
    WRONG_PARAMETER_TYPE,
    PARAMETER_OUT_OF_BOUNDS,
    FORBIDDEN_CONTENT,
    RESOURCE_LIMIT_EXCEEDED,
    MULTIPLE_DOCUMENTS,
    SCALAR_COERCION,
    INVALID_UNICODE
}
