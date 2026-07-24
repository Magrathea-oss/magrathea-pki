package spec.com.magrathea.trustengine.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyYamlParser;

public class DeploymentPolicyYamlParserSpec extends DeploymentPolicyYamlParserSpecSupport {
    public void it_is_initializable() {
        shouldHaveType(DeploymentPolicyYamlParser.class);
    }
}
