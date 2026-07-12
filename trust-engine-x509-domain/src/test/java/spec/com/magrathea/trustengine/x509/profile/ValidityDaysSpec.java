package spec.com.magrathea.trustengine.x509.profile;

import com.magrathea.trustengine.x509.profile.ValidityDays;

public class ValidityDaysSpec extends ValidityDaysSpecSupport {
    public void it_admits_exactly_the_certificate_profile_validity_day_range() {
        shouldBeARecord();

        beConstructedWith(1);
        value().shouldReturn(1);

        ValidityDaysSpec upperBoundary = new ValidityDaysSpec();
        upperBoundary.beConstructedWith(36500);
        upperBoundary.value().shouldReturn(36500);

        for (int rejectedValue : new int[]{0, 36501}) {
            ValidityDaysSpec row = new ValidityDaysSpec();
            row.beConstructedWith(rejectedValue);
            row.shouldThrow(IllegalArgumentException.class).duringInstantiation();
        }
    }
}
