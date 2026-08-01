package com.magrathea.trustengine.apiadapter.x509.deployment.policy;

import com.magrathea.trustengine.application.x509.deployment.policy.DeploymentPolicyEvaluationPort;
import com.magrathea.trustengine.application.x509.deployment.policy.DeploymentPolicyYamlAdmissionPort;
import com.magrathea.trustengine.application.x509.deployment.policy.EvaluateDeploymentPolicyUseCase;
import com.magrathea.trustengine.infrastructure.x509.deployment.policy.inmemory.InMemoryDeploymentPolicySnapshotRepository;
import com.magrathea.trustengine.infrastructure.x509.deployment.policy.PolicyEvaluatorAdapter;
import com.magrathea.trustengine.infrastructure.x509.deployment.policy.SnakeYamlDeploymentPolicyAdmissionAdapter;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshotRepository;
import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = DeploymentPolicySnapshotsCucumberConfiguration.TestConfiguration.class)
public class DeploymentPolicySnapshotsCucumberConfiguration {

    @Configuration
    public static class TestConfiguration {

        @Bean
        DeploymentPolicyYamlAdmissionPort deploymentPolicyYamlAdmissionPort() {
            return new SnakeYamlDeploymentPolicyAdmissionAdapter();
        }

        @Bean
        DeploymentPolicySnapshotRepository deploymentPolicySnapshotRepository() {
            return new InMemoryDeploymentPolicySnapshotRepository();
        }

        @Bean
        DeploymentPolicyEvaluationPort deploymentPolicyEvaluationPort() {
            return new PolicyEvaluatorAdapter();
        }

        @Bean
        EvaluateDeploymentPolicyUseCase evaluateDeploymentPolicyUseCase(
                DeploymentPolicyYamlAdmissionPort admissionPort,
                DeploymentPolicyEvaluationPort evaluationPort,
                DeploymentPolicySnapshotRepository repository) {
            return new EvaluateDeploymentPolicyUseCase(admissionPort, evaluationPort, repository);
        }
    }
}
