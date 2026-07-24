package spec.com.magrathea.trustengine.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySchemaVersion;

public class DeploymentPolicySchemaVersionSpec extends DeploymentPolicySchemaVersionSpecSupport {
    public void it_accepts_valid_schema_version_v1() {
        String validVersion = "deployment-policy-v1";

        shouldBeARecord();
        beConstructedWith(validVersion);

        value().shouldReturn(validVersion);
    }

    public void it_rejects_null_schema_version() {
        beConstructedWith((String) null);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_empty_schema_version() {
        beConstructedWith("");

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_schema_version_with_leading_whitespace() {
        beConstructedWith(" deployment-policy-v1");

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_unsupported_schema_version_v0() {
        beConstructedWith("deployment-policy-v0");

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }
}
