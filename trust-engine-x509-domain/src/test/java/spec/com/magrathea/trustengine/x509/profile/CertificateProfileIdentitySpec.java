package spec.com.magrathea.trustengine.x509.profile;

import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.CertificateProfileIdentity;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;

import java.util.List;

public class CertificateProfileIdentitySpec extends CertificateProfileIdentitySpecSupport {
    public void it_is_the_immutable_golden_identity_derived_by_a_certificate_profile() {
        String canonicalJson = "{\"basicConstraints\":{\"ca\":false},"
                + "\"extendedKeyUsages\":[\"serverAuth\"],"
                + "\"keyUsages\":[\"digitalSignature\",\"keyEncipherment\"],"
                + "\"publicKeyAlgorithms\":[\"EC_P256\",\"RSA_3072\"],"
                + "\"subjectTemplate\":\"CN=${commonName},O=Example PKI\","
                + "\"validityDays\":397}";
        String digest = "d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee";
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-" + digest);

        shouldBeARecord();
        beConstructedWith(canonicalJson, digest, profileId);
        canonicalJson().shouldReturn(canonicalJson);
        sha256DigestHex().shouldReturn(digest);
        certificateProfileId().shouldReturn(profileId);

        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=${commonName},O=Example PKI"),
                List.of(SubjectPublicKeyProfile.RSA_3072, SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(397),
                List.of(KeyUsage.keyEncipherment, KeyUsage.digitalSignature),
                List.of(ExtendedKeyUsage.serverAuth),
                new BasicConstraints(false));

        shouldEqual(profile.identity(),
                new CertificateProfileIdentity(canonicalJson, digest, profileId));
    }
}
