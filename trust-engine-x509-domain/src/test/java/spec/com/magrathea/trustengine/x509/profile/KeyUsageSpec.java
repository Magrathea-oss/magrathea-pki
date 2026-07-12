package spec.com.magrathea.trustengine.x509.profile;

import com.magrathea.trustengine.x509.profile.KeyUsage;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

public class KeyUsageSpec extends KeyUsageSpecSupport {
    public void it_defines_the_exact_case_sensitive_v1_wire_vocabulary() throws Exception {
        shouldBeAnEnum();

        Map<String, String> expectedWireTokens = Map.of(
                "digitalSignature", "digitalSignature",
                "contentCommitment", "contentCommitment",
                "keyEncipherment", "keyEncipherment",
                "dataEncipherment", "dataEncipherment",
                "keyAgreement", "keyAgreement",
                "keyCertSign", "keyCertSign",
                "cRLSign", "cRLSign",
                "encipherOnly", "encipherOnly",
                "decipherOnly", "decipherOnly");

        Set<String> vocabulary = Arrays.stream(KeyUsage.values())
                .map(KeyUsage::name)
                .collect(Collectors.toUnmodifiableSet());
        shouldEqual(vocabulary, expectedWireTokens.keySet());

        Field field = KeyUsage.class.getDeclaredField("wireToken");
        shouldEqual(field.getType(), String.class);
        shouldEqual(field.getModifiers(), Modifier.PRIVATE | Modifier.FINAL);

        Constructor<?>[] constructors = KeyUsage.class.getDeclaredConstructors();
        shouldEqual(constructors.length, 1);
        shouldEqual(constructors[0].getModifiers(), Modifier.PRIVATE);

        Method accessor = KeyUsage.class.getDeclaredMethod("wireToken");
        shouldEqual(accessor.getReturnType(), String.class);
        shouldEqual(accessor.getModifiers(), Modifier.PUBLIC);

        Method finder = KeyUsage.class.getDeclaredMethod("findByWireToken", String.class);
        shouldEqual(finder.getReturnType(), Optional.class);
        shouldEqual(finder.getModifiers(), Modifier.PUBLIC | Modifier.STATIC);

        for (KeyUsage usage : KeyUsage.values()) {
            String wireToken = (String) accessor.invoke(usage);
            shouldEqual(wireToken, expectedWireTokens.get(usage.name()));
            shouldEqual(finder.invoke(null, wireToken), Optional.of(usage));
        }

        shouldEqual(finder.invoke(null, "DigitalSignature"), Optional.empty());
        shouldEqual(finder.invoke(null, " digitalSignature"), Optional.empty());
        shouldEqual(finder.invoke(null, "digitalSignature "), Optional.empty());
        shouldEqual(finder.invoke(null, "unknown"), Optional.empty());
        shouldEqual(finder.invoke(null, new Object[]{null}), Optional.empty());
    }
}
