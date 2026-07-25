package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import java.util.Objects;
/** Authenticated request binding and exact terminal result recovered from the signing journal. */
public record CommittedSigningOperation(
        SigningRequestBinding binding,
        SigningTerminalResult terminalResult) {
    public CommittedSigningOperation {
        Objects.requireNonNull(binding, "binding");
        Objects.requireNonNull(terminalResult, "terminalResult");
    }
}
