package com.magrathea.trustengine.apiadapter.x509.deployment.policy;

import com.magrathea.trustengine.application.x509.deployment.policy.DeploymentPolicyEvaluationPort;
import com.magrathea.trustengine.application.x509.deployment.policy.DeploymentPolicyRepositoryPort;
import com.magrathea.trustengine.application.x509.deployment.policy.DeploymentPolicyYamlAdmissionPort;
import com.magrathea.trustengine.application.x509.deployment.policy.EvaluateDeploymentPolicyUseCase;
import com.magrathea.trustengine.infrastructure.x509.deployment.policy.InMemoryDeploymentPolicySnapshotRepository;
import com.magrathea.trustengine.infrastructure.x509.deployment.policy.PolicyEvaluatorAdapter;
import com.magrathea.trustengine.infrastructure.x509.deployment.policy.SnakeYamlDeploymentPolicyAdmissionAdapter;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import io.cucumber.spring.CucumberContextConfiguration;
import java.util.List;
import java.util.Optional;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.context.ContextConfiguration;

@CucumberContextConfiguration
@ContextConfiguration(classes = DeploymentPolicySnapshotsCucumberConfiguration.TestConfiguration.class)
public class DeploymentPolicySnapshotsCucumberConfiguration {

    @Configuration
    static class TestConfiguration {

        @Bean
        DeploymentPolicyYamlAdmissionPort deploymentPolicyYamlAdmissionPort() {
            return new SnakeYamlDeploymentPolicyAdmissionAdapter();
        }

        @Bean
        DeploymentPolicyRepositoryPort deploymentPolicyRepositoryPort() {
            InMemoryDeploymentPolicySnapshotRepository repo = new InMemoryDeploymentPolicySnapshotRepository();
            return new DeploymentPolicyRepositoryPort() {
                @Override
                public DeploymentPolicySnapshot store(DeploymentPolicySnapshot snapshot) {
                    return repo.store(snapshot);
                }

                @Override
                public Optional<DeploymentPolicySnapshot> findById(DeploymentPolicyId policyId) {
                    return repo.findById(policyId);
                }

                @Override
                public List<DeploymentPolicySnapshot> findAll() {
                    return repo.findAll();
                }

                @Override
                public boolean delete(DeploymentPolicyId policyId) {
                    return repo.delete(policyId);
                }
            };
        }

        @Bean
        DeploymentPolicyEvaluationPort deploymentPolicyEvaluationPort() {
            return new PolicyEvaluatorAdapter();
        }

        @Bean
        EvaluateDeploymentPolicyUseCase evaluateDeploymentPolicyUseCase(
                DeploymentPolicyYamlAdmissionPort admissionPort,
                DeploymentPolicyEvaluationPort evaluationPort,
                DeploymentPolicyRepositoryPort repositoryPort) {
            return new EvaluateDeploymentPolicyUseCase(admissionPort, evaluationPort, repositoryPort);
        }
    }
}
