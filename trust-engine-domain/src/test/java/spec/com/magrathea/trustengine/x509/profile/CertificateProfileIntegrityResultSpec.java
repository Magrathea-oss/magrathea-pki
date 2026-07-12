package spec.com.magrathea.trustengine.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.CertificateProfileIntegrityOutcome;
import com.magrathea.trustengine.x509.profile.CertificateProfileIntegrityResult;

import java.util.List;

public class CertificateProfileIntegrityResultSpec extends CertificateProfileIntegrityResultSpecSupport {
    public void it_compares_profile_ids_as_a_stable_typed_integrity_result() {
        CertificateProfileId expectedProfileId = new CertificateProfileId(
                "x509-profile-v1-sha256-" + "a".repeat(64));
        CertificateProfileId computedProfileId = new CertificateProfileId(
                "x509-profile-v1-sha256-" + "a".repeat(64));
        CertificateProfileId mismatchingProfileId = new CertificateProfileId(
                "x509-profile-v1-sha256-" + "b".repeat(64));

        shouldBeARecord();
        beConstructedWith(expectedProfileId, computedProfileId);
        expectedProfileId().shouldReturn(expectedProfileId);
        computedProfileId().shouldReturn(computedProfileId);
        shouldEqual(List.of(CertificateProfileIntegrityOutcome.values()), List.of(
                CertificateProfileIntegrityOutcome.MATCH,
                CertificateProfileIntegrityOutcome.PROFILE_ID_MISMATCH));

        CertificateProfileIntegrityResult match =
                CertificateProfileIntegrityResult.compare(expectedProfileId, computedProfileId);
        shouldEqual(match.matches(), true);
        shouldEqual(match.outcome(), CertificateProfileIntegrityOutcome.MATCH);

        CertificateProfileIntegrityResult mismatch =
                CertificateProfileIntegrityResult.compare(expectedProfileId, mismatchingProfileId);
        shouldEqual(mismatch.matches(), false);
        shouldEqual(mismatch.outcome(), CertificateProfileIntegrityOutcome.PROFILE_ID_MISMATCH);
        shouldEqual(mismatch.expectedProfileId(), expectedProfileId);
        shouldEqual(mismatch.computedProfileId(), mismatchingProfileId);

        var nullExpected = new CertificateProfileIntegrityResultSpec();
        nullExpected.beConstructedWith(null, mismatchingProfileId);
        nullExpected.shouldThrow(IllegalArgumentException.class).duringInstantiation();

        var nullComputed = new CertificateProfileIntegrityResultSpec();
        nullComputed.beConstructedWith(expectedProfileId, null);
        nullComputed.shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }
}
