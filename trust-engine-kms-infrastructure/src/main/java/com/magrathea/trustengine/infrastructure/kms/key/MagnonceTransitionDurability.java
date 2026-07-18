package com.magrathea.trustengine.infrastructure.kms.key;

import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Set;

/** Fault-injectable durability boundary; production classification remains in the adapter. */
public interface MagnonceTransitionDurability {
    void writeAndForce(Path path, byte[] bytes, Set<PosixFilePermission> permissions)
            throws IOException;

    void renameNoReplace(Path observedSource, Path absentTarget) throws IOException;

    void forceDirectory(Path directory) throws IOException;
}
