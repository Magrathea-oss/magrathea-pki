package spec.com.magrathea.trustengine.kms.key;

import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyLifecycleTransitionRejectedException;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

public class KeyLifecycleStateSpec extends KeyLifecycleStateSpecSupport {
    public void it_preserves_enabled_and_the_key_lifecycle_state_contract() throws Exception {
        shouldBeAnEnum();

        Set<String> vocabulary = Arrays.stream(KeyLifecycleState.values())
                .map(KeyLifecycleState::name)
                .collect(Collectors.toUnmodifiableSet());
        shouldEqual(vocabulary.contains("ENABLED"), true);

        KeyLifecycleState enabled = Enum.valueOf(KeyLifecycleState.class, "ENABLED");
        Field wireToken = KeyLifecycleState.class.getDeclaredField("wireToken");
        shouldEqual(wireToken.getType(), String.class);
        shouldEqual(wireToken.getModifiers(), Modifier.PRIVATE | Modifier.FINAL);
        wireToken.setAccessible(true);
        shouldEqual(wireToken.get(enabled), "ENABLED");

        Method accessor = KeyLifecycleState.class.getDeclaredMethod("wireToken");
        shouldEqual(accessor.getReturnType(), String.class);
        shouldEqual(accessor.getModifiers(), Modifier.PUBLIC);
        shouldEqual(accessor.invoke(enabled), "ENABLED");

        Method finder = KeyLifecycleState.class.getDeclaredMethod("findByWireToken", String.class);
        shouldEqual(finder.getReturnType(), Optional.class);
        shouldEqual(finder.getModifiers(), Modifier.PUBLIC | Modifier.STATIC);
        shouldEqual(finder.invoke(null, "ENABLED"), Optional.of(enabled));
        shouldEqual(finder.invoke(null, "enabled"), Optional.empty());
        shouldEqual(finder.invoke(null, " ENABLED"), Optional.empty());
        shouldEqual(finder.invoke(null, "ENABLED "), Optional.empty());

        Set<String> intrinsicFields = Arrays.stream(KeyLifecycleState.class.getDeclaredFields())
                .filter(field -> !field.isSynthetic() && !field.isEnumConstant())
                .map(Field::getName)
                .collect(Collectors.toUnmodifiableSet());
        shouldEqual(intrinsicFields, Set.of("wireToken"));
        shouldEqual(KeyLifecycleState.class.getPackageName(), "com.magrathea.trustengine.kms.key");
        shouldEqual(KeyLifecycleState.class.getSuperclass(), Enum.class);
        shouldEqual(KeyLifecycleState.class.getInterfaces().length, 0);
    }

    public void it_identifies_pending_audit_with_its_stable_wire_token() {
        KeyLifecycleState pendingAudit = KeyLifecycleState.PENDING_AUDIT;

        shouldEqual(pendingAudit.wireToken(), "PENDING_AUDIT");
        shouldEqual(KeyLifecycleState.findByWireToken("PENDING_AUDIT"), Optional.of(pendingAudit));
    }

    public void it_permits_cryptographic_use_only_after_a_key_is_enabled() {
        shouldEqual(KeyLifecycleState.ENABLED.permitsCryptographicUse(), true);
        shouldEqual(KeyLifecycleState.PENDING_AUDIT.permitsCryptographicUse(), false);
    }

    public void it_completes_only_pending_audit_as_audit_backed_activation() {
        shouldEqual(KeyLifecycleState.PENDING_AUDIT.completeAuditBackedActivation(), KeyLifecycleState.ENABLED);

        try {
            KeyLifecycleState.ENABLED.completeAuditBackedActivation();
            throw new AssertionError("Expected an already enabled key to reject audit-backed activation");
        } catch (KeyLifecycleTransitionRejectedException rejection) {
            shouldEqual(rejection.getMessage(),
                    "Key lifecycle transition from ENABLED to ENABLED is not permitted");
        }
    }

    public void it_identifies_disabled_with_its_stable_exact_wire_token() {
        KeyLifecycleState disabled = KeyLifecycleState.DISABLED;

        shouldEqual(disabled.wireToken(), "DISABLED");
        shouldEqual(KeyLifecycleState.findByWireToken("DISABLED"), Optional.of(disabled));
        shouldEqual(KeyLifecycleState.findByWireToken("disabled"), Optional.empty());
        shouldEqual(KeyLifecycleState.findByWireToken(" DISABLED"), Optional.empty());
        shouldEqual(KeyLifecycleState.findByWireToken("DISABLED "), Optional.empty());
    }

    public void it_completes_operator_disable_only_from_enabled() {
        shouldEqual(KeyLifecycleState.ENABLED.completeOperatorDisable(), KeyLifecycleState.DISABLED);

        try {
            KeyLifecycleState.PENDING_AUDIT.completeOperatorDisable();
            throw new AssertionError("Expected a pending-audit key to reject operator disable");
        } catch (KeyLifecycleTransitionRejectedException rejection) {
            shouldEqual(rejection.getMessage(),
                    "Key lifecycle transition from PENDING_AUDIT to DISABLED is not permitted");
        }

        try {
            KeyLifecycleState.DISABLED.completeOperatorDisable();
            throw new AssertionError("Expected a disabled key to reject repeated operator disable");
        } catch (KeyLifecycleTransitionRejectedException rejection) {
            shouldEqual(rejection.getMessage(),
                    "Key lifecycle transition from DISABLED to DISABLED is not permitted");
        }
    }

    public void it_identifies_the_terminal_destruction_protocol_with_stable_exact_wire_tokens() {
        KeyLifecycleState destroying = KeyLifecycleState.DESTROYING;
        KeyLifecycleState destroyed = KeyLifecycleState.DESTROYED;

        shouldEqual(destroying.wireToken(), "DESTROYING");
        shouldEqual(destroyed.wireToken(), "DESTROYED");
        shouldEqual(KeyLifecycleState.findByWireToken("DESTROYING"), Optional.of(destroying));
        shouldEqual(KeyLifecycleState.findByWireToken("DESTROYED"), Optional.of(destroyed));
        shouldEqual(KeyLifecycleState.findByWireToken("destroying"), Optional.empty());
        shouldEqual(KeyLifecycleState.findByWireToken("destroyed"), Optional.empty());
        shouldEqual(KeyLifecycleState.findByWireToken(" DESTROYING"), Optional.empty());
        shouldEqual(KeyLifecycleState.findByWireToken(" DESTROYED"), Optional.empty());
        shouldEqual(KeyLifecycleState.findByWireToken("DESTROYING "), Optional.empty());
        shouldEqual(KeyLifecycleState.findByWireToken("DESTROYED "), Optional.empty());
    }

    public void it_begins_terminal_destruction_only_from_enabled_or_disabled() {
        shouldEqual(KeyLifecycleState.ENABLED.beginTerminalDestruction(), KeyLifecycleState.DESTROYING);
        shouldEqual(KeyLifecycleState.DISABLED.beginTerminalDestruction(), KeyLifecycleState.DESTROYING);

        for (KeyLifecycleState rejectedSource : new KeyLifecycleState[] {
                KeyLifecycleState.PENDING_AUDIT,
                KeyLifecycleState.DESTROYING,
                KeyLifecycleState.DESTROYED
        }) {
            try {
                rejectedSource.beginTerminalDestruction();
                throw new AssertionError("Expected " + rejectedSource + " to reject terminal destruction");
            } catch (KeyLifecycleTransitionRejectedException rejection) {
                shouldEqual(rejection.getMessage(),
                        "Key lifecycle transition from " + rejectedSource + " to DESTROYING is not permitted");
            }
        }
    }

    public void it_completes_terminal_destruction_only_after_provider_scoped_destruction() {
        shouldEqual(KeyLifecycleState.DESTROYING.completeTerminalDestruction(), KeyLifecycleState.DESTROYED);

        for (KeyLifecycleState rejectedSource : new KeyLifecycleState[] {
                KeyLifecycleState.ENABLED,
                KeyLifecycleState.PENDING_AUDIT,
                KeyLifecycleState.DISABLED,
                KeyLifecycleState.DESTROYED
        }) {
            try {
                rejectedSource.completeTerminalDestruction();
                throw new AssertionError("Expected " + rejectedSource + " to reject terminal destruction completion");
            } catch (KeyLifecycleTransitionRejectedException rejection) {
                shouldEqual(rejection.getMessage(),
                        "Key lifecycle transition from " + rejectedSource + " to DESTROYED is not permitted");
            }
        }
    }
}
