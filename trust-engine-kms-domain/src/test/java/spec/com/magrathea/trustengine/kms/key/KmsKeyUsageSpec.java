package spec.com.magrathea.trustengine.kms.key;

import com.magrathea.trustengine.kms.key.KmsKeyUsage;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

public class KmsKeyUsageSpec extends KmsKeyUsageSpecSupport {
    public void it_defines_the_initial_kms_key_usage_taxonomy() throws Exception {
        shouldBeAnEnum();

        Set<String> vocabulary = Arrays.stream(KmsKeyUsage.values())
                .map(KmsKeyUsage::name)
                .collect(Collectors.toUnmodifiableSet());
        shouldEqual(vocabulary, Set.of("SIGN"));

        KmsKeyUsage sign = Enum.valueOf(KmsKeyUsage.class, "SIGN");
        Field wireToken = KmsKeyUsage.class.getDeclaredField("wireToken");
        shouldEqual(wireToken.getType(), String.class);
        shouldEqual(wireToken.getModifiers(), Modifier.PRIVATE | Modifier.FINAL);
        wireToken.setAccessible(true);
        shouldEqual(wireToken.get(sign), "SIGN");

        Method accessor = KmsKeyUsage.class.getDeclaredMethod("wireToken");
        shouldEqual(accessor.getReturnType(), String.class);
        shouldEqual(accessor.getModifiers(), Modifier.PUBLIC);
        shouldEqual(accessor.invoke(sign), "SIGN");

        Method finder = KmsKeyUsage.class.getDeclaredMethod("findByWireToken", String.class);
        shouldEqual(finder.getReturnType(), Optional.class);
        shouldEqual(finder.getModifiers(), Modifier.PUBLIC | Modifier.STATIC);
        shouldEqual(finder.invoke(null, "SIGN"), Optional.of(sign));
        shouldEqual(finder.invoke(null, "sign"), Optional.empty());
        shouldEqual(finder.invoke(null, " SIGN"), Optional.empty());
        shouldEqual(finder.invoke(null, "SIGN "), Optional.empty());

        Set<String> intrinsicFields = Arrays.stream(KmsKeyUsage.class.getDeclaredFields())
                .filter(field -> !field.isSynthetic() && !field.isEnumConstant())
                .map(Field::getName)
                .collect(Collectors.toUnmodifiableSet());
        shouldEqual(intrinsicFields, Set.of("wireToken"));
        shouldEqual(KmsKeyUsage.class.getPackageName(), "com.magrathea.trustengine.kms.key");
        shouldEqual(KmsKeyUsage.class.getSuperclass(), Enum.class);
        shouldEqual(KmsKeyUsage.class.getInterfaces().length, 0);
    }
}
