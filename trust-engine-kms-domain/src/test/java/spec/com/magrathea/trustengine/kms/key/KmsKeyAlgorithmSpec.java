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
        shouldEqual(vocabulary, Set.of("RSA_2048", "RSA_4096", "EC_P256", "EC_P384", "EC_P521", "AES_256",
                "ML_DSA_44", "ML_DSA_65", "ML_DSA_87", "SLH_DSA_SHA2_128S", "SLH_DSA_SHA2_128F",
                "SLH_DSA_SHA2_192S", "SLH_DSA_SHA2_192F", "SLH_DSA_SHA2_256S", "SLH_DSA_SHA2_256F", "SLH_DSA_SHAKE_128S",
                "SLH_DSA_SHAKE_128F", "SLH_DSA_SHAKE_192S", "SLH_DSA_SHAKE_192F", "SLH_DSA_SHAKE_256S", "SLH_DSA_SHAKE_256F",
                "ML_KEM_512", "ML_KEM_768", "ML_KEM_1024"));

        KmsKeyAlgorithm rsa2048 = Enum.valueOf(KmsKeyAlgorithm.class, "RSA_2048");
        KmsKeyAlgorithm rsa4096 = Enum.valueOf(KmsKeyAlgorithm.class, "RSA_4096");
        KmsKeyAlgorithm ecP256 = Enum.valueOf(KmsKeyAlgorithm.class, "EC_P256");
        KmsKeyAlgorithm ecP384 = Enum.valueOf(KmsKeyAlgorithm.class, "EC_P384");
        KmsKeyAlgorithm ecP521 = Enum.valueOf(KmsKeyAlgorithm.class, "EC_P521");
        KmsKeyAlgorithm aes256 = Enum.valueOf(KmsKeyAlgorithm.class, "AES_256");
        KmsKeyAlgorithm mlDsa65 = Enum.valueOf(KmsKeyAlgorithm.class, "ML_DSA_65");
        Field wireToken = KmsKeyAlgorithm.class.getDeclaredField("wireToken");
        shouldEqual(wireToken.getType(), String.class);
        shouldEqual(wireToken.getModifiers(), Modifier.PRIVATE | Modifier.FINAL);
        wireToken.setAccessible(true);
        shouldEqual(wireToken.get(rsa2048), "RSA_2048");
        shouldEqual(wireToken.get(rsa4096), "RSA_4096");
        shouldEqual(wireToken.get(ecP256), "EC_P256");
        shouldEqual(wireToken.get(ecP384), "EC_P384");
        shouldEqual(wireToken.get(ecP521), "EC_P521");
        shouldEqual(wireToken.get(aes256), "AES_256");
        shouldEqual(wireToken.get(mlDsa65), "ML_DSA_65");

        Method accessor = KmsKeyAlgorithm.class.getDeclaredMethod("wireToken");
        shouldEqual(accessor.getReturnType(), String.class);
        shouldEqual(accessor.getModifiers(), Modifier.PUBLIC);
        shouldEqual(accessor.invoke(rsa2048), "RSA_2048");
        shouldEqual(accessor.invoke(rsa4096), "RSA_4096");
        shouldEqual(accessor.invoke(ecP256), "EC_P256");
        shouldEqual(accessor.invoke(ecP384), "EC_P384");
        shouldEqual(accessor.invoke(ecP521), "EC_P521");
        shouldEqual(accessor.invoke(aes256), "AES_256");
        shouldEqual(accessor.invoke(mlDsa65), "ML_DSA_65");

        Method finder = KmsKeyAlgorithm.class.getDeclaredMethod("findByWireToken", String.class);
        shouldEqual(finder.getReturnType(), Optional.class);
        shouldEqual(finder.getModifiers(), Modifier.PUBLIC | Modifier.STATIC);
        shouldEqual(finder.invoke(null, "RSA_2048"), Optional.of(rsa2048));
        shouldEqual(finder.invoke(null, "RSA_4096"), Optional.of(rsa4096));
        shouldEqual(finder.invoke(null, "EC_P256"), Optional.of(ecP256));
        shouldEqual(finder.invoke(null, "EC_P384"), Optional.of(ecP384));
        shouldEqual(finder.invoke(null, "EC_P521"), Optional.of(ecP521));
        shouldEqual(finder.invoke(null, "AES_256"), Optional.of(aes256));
        shouldEqual(finder.invoke(null, "ML_DSA_65"), Optional.of(mlDsa65));
        shouldEqual(finder.invoke(null, "ML-DSA-65"), Optional.empty());
        for (String token : vocabulary) {
            var value = Enum.valueOf(KmsKeyAlgorithm.class, token);
            shouldEqual(value.wireToken(), token);
            shouldEqual(finder.invoke(null, token), Optional.of(value));
        }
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
