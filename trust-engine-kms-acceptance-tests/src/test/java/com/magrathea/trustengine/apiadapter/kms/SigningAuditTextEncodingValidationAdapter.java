package com.magrathea.trustengine.apiadapter.kms;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

/** Reflection bridge to the package-private signing-audit text serializer. */
final class SigningAuditTextEncodingValidationAdapter {
    private static final Method UTF8 = accessibleMethod();

    private SigningAuditTextEncodingValidationAdapter() {}

    static byte[] encodeUtf8(String value, int maximumBytes) throws IOException {
        try {
            return (byte[]) UTF8.invoke(null, value, maximumBytes);
        } catch (IllegalAccessException inaccessible) {
            throw new IllegalStateException("Signing-audit serializer is inaccessible", inaccessible);
        } catch (InvocationTargetException failed) {
            Throwable cause = failed.getCause();
            if (cause instanceof IOException ioFailure) {
                throw ioFailure;
            }
            if (cause instanceof RuntimeException runtimeFailure) {
                throw runtimeFailure;
            }
            if (cause instanceof Error error) {
                throw error;
            }
            throw new IOException("Signing-audit UTF-8 encoding failed", cause);
        }
    }

    private static Method accessibleMethod() {
        try {
            Method method = Class.forName(
                    "com.magrathea.trustengine.infrastructure.kms.audit.SigningAuditRecordSerializer")
                    .getDeclaredMethod("utf8", String.class, int.class);
            if (!method.trySetAccessible()) {
                throw new IllegalStateException("Signing-audit text method is inaccessible");
            }
            return method;
        } catch (ReflectiveOperationException unavailable) {
            throw new ExceptionInInitializerError(unavailable);
        }
    }
}
