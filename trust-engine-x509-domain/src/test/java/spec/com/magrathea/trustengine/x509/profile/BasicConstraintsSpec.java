package spec.com.magrathea.trustengine.x509.profile;

import com.magrathea.trustengine.x509.profile.BasicConstraints;

public class BasicConstraintsSpec extends BasicConstraintsSpecSupport {
    public void it_represents_the_certificate_authority_flag() {
        shouldBeARecord();
        beConstructedWith(false);

        ca().shouldReturn(false);
    }
}
