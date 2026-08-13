package spec.com.magrathea.trustengine.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.CertificateProfileIdentity;

import java.util.List;

public class CertificateProfileIdentitySpec extends CertificateProfileIdentitySpecSupport {
    public void it_is_the_immutable_golden_identity_value_object() {
        String canonicalJson = "{\"basicConstraints\":{\"ca\":false,\"pathLength\":0},"
                + "\"extendedKeyUsages\":[\"serverAuth\"],"
                + "\"keyUsages\":[\"digitalSignature\",\"keyEncipherment\"],"
                + "\"publicKeyAlgorithms\":[\"EC_P256\",\"RSA_3072\"],"
                + "\"subjectTemplate\":\"CN=${commonName},O=Example PKI\","
                + "\"validityDays\":397}";
        String digest = "34f1f77f7fc824151763720fe93962cf0ced7adcd8536ce13faa345b56a2b3b1";
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-" + digest);

        shouldBeARecord();
        beConstructedWith(canonicalJson, digest, profileId);
        canonicalJson().shouldReturn(canonicalJson);
        sha256DigestHex().shouldReturn(digest);
        certificateProfileId().shouldReturn(profileId);
    }
}
