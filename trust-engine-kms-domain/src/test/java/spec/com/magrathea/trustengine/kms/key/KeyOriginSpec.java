package spec.com.magrathea.trustengine.kms.key;

import com.magrathea.trustengine.kms.key.KeyOrigin;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

public class KeyOriginSpec extends KeyOriginSpecSupport {
    public void it_defines_generated_as_the_initial_key_origin() throws Exception {
        shouldBeAnEnum();

        Set<String> vocabulary = Arrays.stream(KeyOrigin.values())
                .map(KeyOrigin::name)
                .collect(Collectors.toUnmodifiableSet());
        shouldEqual(vocabulary, Set.of("GENERATED", "IMPORTED"));

        KeyOrigin generated = Enum.valueOf(KeyOrigin.class, "GENERATED");
        KeyOrigin imported = Enum.valueOf(KeyOrigin.class, "IMPORTED");
        Field wireToken = KeyOrigin.class.getDeclaredField("wireToken");
        shouldEqual(wireToken.getType(), String.class);
        shouldEqual(wireToken.getModifiers(), Modifier.PRIVATE | Modifier.FINAL);
        wireToken.setAccessible(true);
        shouldEqual(wireToken.get(generated), "GENERATED");
        shouldEqual(wireToken.get(imported), "IMPORTED");

        Method accessor = KeyOrigin.class.getDeclaredMethod("wireToken");
        shouldEqual(accessor.getReturnType(), String.class);
        shouldEqual(accessor.getModifiers(), Modifier.PUBLIC);
        shouldEqual(accessor.invoke(generated), "GENERATED");
        shouldEqual(accessor.invoke(imported), "IMPORTED");

        Method finder = KeyOrigin.class.getDeclaredMethod("findByWireToken", String.class);
        shouldEqual(finder.getReturnType(), Optional.class);
        shouldEqual(finder.getModifiers(), Modifier.PUBLIC | Modifier.STATIC);
        shouldEqual(finder.invoke(null, "GENERATED"), Optional.of(generated));
        shouldEqual(finder.invoke(null, "IMPORTED"), Optional.of(imported));
        shouldEqual(finder.invoke(null, "generated"), Optional.empty());
        shouldEqual(finder.invoke(null, " GENERATED"), Optional.empty());
        shouldEqual(finder.invoke(null, "GENERATED "), Optional.empty());

        Set<String> intrinsicFields = Arrays.stream(KeyOrigin.class.getDeclaredFields())
                .filter(field -> !field.isSynthetic() && !field.isEnumConstant())
                .map(Field::getName)
                .collect(Collectors.toUnmodifiableSet());
        shouldEqual(intrinsicFields, Set.of("wireToken"));
        shouldEqual(KeyOrigin.class.getPackageName(), "com.magrathea.trustengine.kms.key");
        shouldEqual(KeyOrigin.class.getSuperclass(), Enum.class);
        shouldEqual(KeyOrigin.class.getInterfaces().length, 0);
    }
}
