package spec.com.magrathea.trustengine.kms.key;

import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

public class KmsKeyAlgorithmSpec extends KmsKeyAlgorithmSpecSupport {
    public void it_defines_the_provider_neutral_kms_key_algorithm_taxonomy() throws Exception {
        shouldBeAnEnum();

        Set<String> vocabulary = Arrays.stream(KmsKeyAlgorithm.values())
                .map(KmsKeyAlgorithm::name)
                .collect(Collectors.toUnmodifiableSet());
        shouldEqual(vocabulary, Set.of("EC_P256", "AES_256"));

        KmsKeyAlgorithm ecP256 = Enum.valueOf(KmsKeyAlgorithm.class, "EC_P256");
        KmsKeyAlgorithm aes256 = Enum.valueOf(KmsKeyAlgorithm.class, "AES_256");
        Field wireToken = KmsKeyAlgorithm.class.getDeclaredField("wireToken");
        shouldEqual(wireToken.getType(), String.class);
        shouldEqual(wireToken.getModifiers(), Modifier.PRIVATE | Modifier.FINAL);
        wireToken.setAccessible(true);
        shouldEqual(wireToken.get(ecP256), "EC_P256");
        shouldEqual(wireToken.get(aes256), "AES_256");

        Method accessor = KmsKeyAlgorithm.class.getDeclaredMethod("wireToken");
        shouldEqual(accessor.getReturnType(), String.class);
        shouldEqual(accessor.getModifiers(), Modifier.PUBLIC);
        shouldEqual(accessor.invoke(ecP256), "EC_P256");
        shouldEqual(accessor.invoke(aes256), "AES_256");

        Method finder = KmsKeyAlgorithm.class.getDeclaredMethod("findByWireToken", String.class);
        shouldEqual(finder.getReturnType(), Optional.class);
        shouldEqual(finder.getModifiers(), Modifier.PUBLIC | Modifier.STATIC);
        shouldEqual(finder.invoke(null, "EC_P256"), Optional.of(ecP256));
        shouldEqual(finder.invoke(null, "AES_256"), Optional.of(aes256));
        shouldEqual(finder.invoke(null, "ec_p256"), Optional.empty());
        shouldEqual(finder.invoke(null, "aes_256"), Optional.empty());
        shouldEqual(finder.invoke(null, " EC_P256"), Optional.empty());
        shouldEqual(finder.invoke(null, "EC_P256 "), Optional.empty());

        Set<String> intrinsicFields = Arrays.stream(KmsKeyAlgorithm.class.getDeclaredFields())
                .filter(field -> !field.isSynthetic() && !field.isEnumConstant())
                .map(Field::getName)
                .collect(Collectors.toUnmodifiableSet());
        shouldEqual(intrinsicFields, Set.of("wireToken"));
        shouldEqual(KmsKeyAlgorithm.class.getPackageName(), "com.magrathea.trustengine.kms.key");
        shouldEqual(KmsKeyAlgorithm.class.getSuperclass(), Enum.class);
        shouldEqual(KmsKeyAlgorithm.class.getInterfaces().length, 0);
    }
}
