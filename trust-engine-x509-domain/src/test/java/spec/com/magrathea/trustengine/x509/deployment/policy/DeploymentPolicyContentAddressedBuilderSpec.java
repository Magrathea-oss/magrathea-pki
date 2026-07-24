package spec.com.magrathea.trustengine.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyContentAddressedBuilder;

public class DeploymentPolicyContentAddressedBuilderSpec extends DeploymentPolicyContentAddressedBuilderSpecSupport {
    public void it_is_initializable() {
        shouldHaveType(DeploymentPolicyContentAddressedBuilder.class);
    }
}
