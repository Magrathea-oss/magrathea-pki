package spec.com.magrathea.trustengine.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleState;
import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;

public class CertificateProfileLifecycleStateSpec extends CertificateProfileLifecycleStateSpecSupport {
    public void it_defines_the_closed_approved_manifest_status_vocabulary() {
        Set<String> vocabulary = Arrays.stream(CertificateProfileLifecycleState.values())
                .map(Enum::name)
                .collect(Collectors.toUnmodifiableSet());
        shouldEqual(vocabulary, Set.of("draft", "active", "deprecated", "revoked", "archived"));
    }
}
