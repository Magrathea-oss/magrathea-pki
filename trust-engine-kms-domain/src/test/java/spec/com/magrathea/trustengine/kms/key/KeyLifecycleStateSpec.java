package spec.com.magrathea.trustengine.kms.key;

import com.magrathea.trustengine.kms.key.KeyLifecycleState;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

public class KeyLifecycleStateSpec extends KeyLifecycleStateSpecSupport {
    public void it_defines_the_initial_key_lifecycle_state_vocabulary() throws Exception {
        shouldBeAnEnum();

        Set<String> vocabulary = Arrays.stream(KeyLifecycleState.values())
                .map(KeyLifecycleState::name)
                .collect(Collectors.toUnmodifiableSet());
        shouldEqual(vocabulary, Set.of("ENABLED"));

        KeyLifecycleState enabled = Enum.valueOf(KeyLifecycleState.class, "ENABLED");
        Field wireToken = KeyLifecycleState.class.getDeclaredField("wireToken");
        shouldEqual(wireToken.getType(), String.class);
        shouldEqual(wireToken.getModifiers(), Modifier.PRIVATE | Modifier.FINAL);
        wireToken.setAccessible(true);
        shouldEqual(wireToken.get(enabled), "ENABLED");

        Method accessor = KeyLifecycleState.class.getDeclaredMethod("wireToken");
        shouldEqual(accessor.getReturnType(), String.class);
        shouldEqual(accessor.getModifiers(), Modifier.PUBLIC);
        shouldEqual(accessor.invoke(enabled), "ENABLED");

        Method finder = KeyLifecycleState.class.getDeclaredMethod("findByWireToken", String.class);
        shouldEqual(finder.getReturnType(), Optional.class);
        shouldEqual(finder.getModifiers(), Modifier.PUBLIC | Modifier.STATIC);
        shouldEqual(finder.invoke(null, "ENABLED"), Optional.of(enabled));
        shouldEqual(finder.invoke(null, "enabled"), Optional.empty());
        shouldEqual(finder.invoke(null, " ENABLED"), Optional.empty());
        shouldEqual(finder.invoke(null, "ENABLED "), Optional.empty());

        Set<String> intrinsicFields = Arrays.stream(KeyLifecycleState.class.getDeclaredFields())
                .filter(field -> !field.isSynthetic() && !field.isEnumConstant())
                .map(Field::getName)
                .collect(Collectors.toUnmodifiableSet());
        shouldEqual(intrinsicFields, Set.of("wireToken"));
        shouldEqual(KeyLifecycleState.class.getPackageName(), "com.magrathea.trustengine.kms.key");
        shouldEqual(KeyLifecycleState.class.getSuperclass(), Enum.class);
        shouldEqual(KeyLifecycleState.class.getInterfaces().length, 0);
    }
}
