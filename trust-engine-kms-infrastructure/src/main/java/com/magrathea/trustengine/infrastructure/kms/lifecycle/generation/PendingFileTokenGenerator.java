package com.magrathea.trustengine.infrastructure.kms.lifecycle.generation;

/** Supplies opaque tokens used only to name exclusively created pending custody files. */
@FunctionalInterface
public interface PendingFileTokenGenerator {
    String nextToken();
}
