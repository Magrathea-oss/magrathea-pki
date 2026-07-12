package spec.com.magrathea.trustengine.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleState;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

public class CertificateProfileLifecycleStateSpec extends CertificateProfileLifecycleStateSpecSupport {
    public void it_defines_the_exact_case_sensitive_lifecycle_wire_vocabulary() throws Exception {
        shouldBeAnEnum();

        Map<String, String> expectedWireTokens = Map.of(
                "draft", "draft",
                "active", "active",
                "deprecated", "deprecated",
                "revoked", "revoked",
                "archived", "archived");

        Set<String> vocabulary = Arrays.stream(CertificateProfileLifecycleState.values())
                .map(CertificateProfileLifecycleState::name)
                .collect(Collectors.toUnmodifiableSet());
        shouldEqual(vocabulary, expectedWireTokens.keySet());

        Field field = CertificateProfileLifecycleState.class.getDeclaredField("wireToken");
        shouldEqual(field.getType(), String.class);
        shouldEqual(field.getModifiers(), Modifier.PRIVATE | Modifier.FINAL);

        Constructor<?>[] constructors = CertificateProfileLifecycleState.class.getDeclaredConstructors();
        shouldEqual(constructors.length, 1);
        shouldEqual(constructors[0].getModifiers(), Modifier.PRIVATE);

        Method accessor = CertificateProfileLifecycleState.class.getDeclaredMethod("wireToken");
        shouldEqual(accessor.getReturnType(), String.class);
        shouldEqual(accessor.getModifiers(), Modifier.PUBLIC);

        Method finder = CertificateProfileLifecycleState.class.getDeclaredMethod("findByWireToken", String.class);
        shouldEqual(finder.getReturnType(), Optional.class);
        shouldEqual(finder.getModifiers(), Modifier.PUBLIC | Modifier.STATIC);

        for (CertificateProfileLifecycleState state : CertificateProfileLifecycleState.values()) {
            String wireToken = (String) accessor.invoke(state);
            shouldEqual(wireToken, expectedWireTokens.get(state.name()));
            shouldEqual(finder.invoke(null, wireToken), Optional.of(state));
        }

        shouldEqual(finder.invoke(null, "Draft"), Optional.empty());
        shouldEqual(finder.invoke(null, " draft"), Optional.empty());
        shouldEqual(finder.invoke(null, "draft "), Optional.empty());
        shouldEqual(finder.invoke(null, "unknown"), Optional.empty());
        shouldEqual(finder.invoke(null, new Object[]{null}), Optional.empty());
    }
}
