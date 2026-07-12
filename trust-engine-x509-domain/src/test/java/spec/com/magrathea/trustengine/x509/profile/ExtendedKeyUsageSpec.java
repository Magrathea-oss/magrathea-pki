package spec.com.magrathea.trustengine.x509.profile;

import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Map;
import java.util.Optional;

public class ExtendedKeyUsageSpec extends ExtendedKeyUsageSpecSupport {
    public void it_defines_the_exact_case_sensitive_v1_wire_vocabulary() throws Exception {
        shouldBeAnEnum();

        Map<String, String> expectedWireTokens = Map.of(
                "serverAuth", "serverAuth",
                "clientAuth", "clientAuth",
                "codeSigning", "codeSigning",
                "emailProtection", "emailProtection",
                "timeStamping", "timeStamping",
                "ocspSigning", "ocspSigning",
                "anyExtendedKeyUsage", "anyExtendedKeyUsage");

        shouldEqual(ExtendedKeyUsage.values().length, expectedWireTokens.size());
        for (String name : expectedWireTokens.keySet()) {
            shouldEqual(ExtendedKeyUsage.valueOf(name).name(), name);
        }

        Field field = ExtendedKeyUsage.class.getDeclaredField("wireToken");
        shouldEqual(field.getType(), String.class);
        shouldEqual(field.getModifiers(), Modifier.PRIVATE | Modifier.FINAL);

        Constructor<?>[] constructors = ExtendedKeyUsage.class.getDeclaredConstructors();
        shouldEqual(constructors.length, 1);
        shouldEqual(constructors[0].getModifiers(), Modifier.PRIVATE);

        Method accessor = ExtendedKeyUsage.class.getDeclaredMethod("wireToken");
        shouldEqual(accessor.getReturnType(), String.class);
        shouldEqual(accessor.getModifiers(), Modifier.PUBLIC);

        Method finder = ExtendedKeyUsage.class.getDeclaredMethod("findByWireToken", String.class);
        shouldEqual(finder.getReturnType(), Optional.class);
        shouldEqual(finder.getModifiers(), Modifier.PUBLIC | Modifier.STATIC);

        for (ExtendedKeyUsage usage : ExtendedKeyUsage.values()) {
            String wireToken = (String) accessor.invoke(usage);
            shouldEqual(wireToken, expectedWireTokens.get(usage.name()));
            shouldEqual(finder.invoke(null, wireToken), Optional.of(usage));
        }

        shouldEqual(finder.invoke(null, "ServerAuth"), Optional.empty());
        shouldEqual(finder.invoke(null, " serverAuth"), Optional.empty());
        shouldEqual(finder.invoke(null, "serverAuth "), Optional.empty());
        shouldEqual(finder.invoke(null, "unknown"), Optional.empty());
        shouldEqual(finder.invoke(null, new Object[]{null}), Optional.empty());
    }
}
