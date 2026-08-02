package spec.com.magrathea.trustengine.x509.profile.lifecycle;

import com.magrathea.trustengine.x509.profile.lifecycle.ProfileLifecycleId;

public class ProfileLifecycleIdSpec extends ProfileLifecycleIdSpecSupport {

    private static final String VALID_ID = "x509-profile/abc123";
    private static final String VALID_ID_WITH_HYPHEN = "x509-profile/a-b-c-123";
    private static final String VALID_ID_MAX_LENGTH = "x509-profile/" + "a".repeat(61);
    private static final String VALID_ID_MAX_LENGTH_WITH_TRAILING = "x509-profile/" + "a".repeat(61) + "b";

    public void it_preserves_the_value() {
        shouldBeARecord();
        beConstructedWith(VALID_ID);
        value().shouldReturn(VALID_ID);
    }

    public void it_rejects_a_null_value() {
        beConstructedWith((String) null);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_an_empty_string() {
        beConstructedWith("");
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_a_blank_whitespace_string() {
        beConstructedWith("   ");
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_a_value_without_the_x509_profile_prefix() {
        beConstructedWith("abc/def");
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_a_value_with_invalid_characters() {
        beConstructedWith("x509-profile/ABC-DEF");
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_a_value_starting_with_hyphen_after_slash() {
        beConstructedWith("x509-profile/-abc");
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_a_value_ending_with_hyphen() {
        beConstructedWith("x509-profile/abc-");
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_a_value_with_exactly_64_chars_body() {
        beConstructedWith("x509-profile/" + "a".repeat(64));
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_accepts_a_valid_value_with_hyphens() {
        beConstructedWith(VALID_ID_WITH_HYPHEN);
        value().shouldReturn(VALID_ID_WITH_HYPHEN);
    }

    public void it_accepts_a_single_character_body() {
        beConstructedWith("x509-profile/a");
        value().shouldReturn("x509-profile/a");
    }

    public void it_accepts_a_maximum_length_body_of_63_chars() {
        beConstructedWith(VALID_ID_MAX_LENGTH);
        value().shouldReturn(VALID_ID_MAX_LENGTH);
    }

    public void it_accepts_a_maximum_length_body_with_trailing_alphanumeric() {
        beConstructedWith(VALID_ID_MAX_LENGTH_WITH_TRAILING);
        value().shouldReturn(VALID_ID_MAX_LENGTH_WITH_TRAILING);
    }

    public void it_supports_case_sensitive_equality() {
        ProfileLifecycleId first = new ProfileLifecycleId(VALID_ID);
        ProfileLifecycleId second = new ProfileLifecycleId(VALID_ID);
        shouldEqual(first, second);
        shouldEqual(first.hashCode(), second.hashCode());
    }

    public void it_distinguishes_unequal_values() {
        ProfileLifecycleId first = new ProfileLifecycleId(VALID_ID);
        ProfileLifecycleId second = new ProfileLifecycleId("x509-profile/def456");
        shouldNotEqual(first, second);
    }
}
