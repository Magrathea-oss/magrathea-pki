package com.magrathea.trustengine.application.kms.profile;

/** Deployment authorization for generating a key using a selected profile revision. */
@FunctionalInterface
public interface KeyBaseProfileAuthorizationPort {
    boolean permitsGeneration(String authenticatedCallerIdentity, KeyBaseProfile profile);
}
