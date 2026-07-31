package com.magrathea.trustengine.kms.signing.journal;

import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;

public record CommitSigningCommand(SigningRequestBinding binding, SigningTerminalResult result) {
    public CommitSigningCommand {
        java.util.Objects.requireNonNull(binding, "binding");
        java.util.Objects.requireNonNull(result, "result");
    }
}
