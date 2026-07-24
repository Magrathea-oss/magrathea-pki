package spec.com.magrathea.trustengine.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshotRepository;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

public class DeploymentPolicySnapshotRepositorySpec extends DeploymentPolicySnapshotRepositorySpecSupport {

    public void it_is_an_interface() {
        shouldBeAnInterface();
    }

    public void it_has_store_method() {
        Method method = findMethod("store", DeploymentPolicySnapshot.class);
        Class<?> returnType = method.getReturnType();
        shouldBe(returnType, DeploymentPolicySnapshot.class);
    }

    public void it_has_find_by_id_method() {
        Method method = findMethod("findById", DeploymentPolicyId.class);
        Class<?> returnType = method.getReturnType();
        shouldBe(returnType, Optional.class);
    }

    public void it_has_find_all_method() {
        Method method = findMethod("findAll");
        Class<?> returnType = method.getReturnType();
        shouldBe(returnType, List.class);
    }

    public void it_has_delete_method() {
        Method method = findMethod("delete", DeploymentPolicyId.class);
        Class<?> returnType = method.getReturnType();
        shouldBe(returnType, boolean.class);
    }

    private Method findMethod(String name, Class<?>... paramTypes) {
        try {
            Method method = DeploymentPolicySnapshotRepository.class.getMethod(name, paramTypes);
            return method;
        } catch (NoSuchMethodException e) {
            throw new AssertionError(
                    "Method " + name + " with parameters " + Arrays.toString(paramTypes) + " not found");
        }
    }
}
