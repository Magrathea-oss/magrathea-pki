package spec.com.magrathea.trustengine.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;

public class DeploymentPolicyIdSpec extends DeploymentPolicyIdSpecSupport {
    public void it_accepts_canonical_deployment_policy_identifier() {
        String canonicalValue = "deployment-policy-v1-sha256-6f1ed002ab5595859014ebf0951522d9b0214b864e3ae49b43c9d9f9b8a47f76";

        shouldBeARecord();
        beConstructedWith(canonicalValue);

        value().shouldReturn(canonicalValue);
    }

    public void it_rejects_null_deployment_policy_identifier() {
        beConstructedWith((String) null);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_deployment_policy_identifier_with_leading_whitespace() {
        beConstructedWith(" deployment-policy-v1-sha256-d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee");

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_deployment_policy_identifier_with_wrong_prefix() {
        beConstructedWith("x509-profile-v1-sha256-6f1ed002ab5595859014ebf0951522d9b0214b864e3ae49b43c9d9f9b8a47f76");

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_deployment_policy_identifier_with_short_digest() {
        beConstructedWith("deployment-policy-v1-sha256-abc");

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }
}
