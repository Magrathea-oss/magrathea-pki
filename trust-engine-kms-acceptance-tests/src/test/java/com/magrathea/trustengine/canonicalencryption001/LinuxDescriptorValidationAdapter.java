package com.magrathea.trustengine.canonicalencryption001;

import com.magrathea.trustengine.infrastructure.kms.key.LinuxNoFollowFileDescriptor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

/** Acceptance bridge to package-private descriptor fault and leak observation seams. */
final class LinuxDescriptorValidationAdapter {
    private static final Class<?> TYPE = LinuxNoFollowFileDescriptor.class;
    private static final Method OPEN_COUNT = accessibleMethod(
            "openNativeDescriptorCountForAcceptance");
    private static final Method BEFORE_OPEN = accessibleMethod(
            "runBeforeOpenOnceForAcceptance", Runnable.class);
    private static final Method INVALIDATE_CLOSE = accessibleMethod(
            "invalidateBeforeCloseOnceForAcceptance");

    private LinuxDescriptorValidationAdapter() {
    }

    static int openDescriptorCount() {
        return invoke(OPEN_COUNT, Integer.class);
    }

    static void runBeforeOpenOnce(Runnable operation) {
        invoke(BEFORE_OPEN, Void.class, operation);
    }

    static void invalidateBeforeCloseOnce() {
        invoke(INVALIDATE_CLOSE, Void.class);
    }

    private static Method accessibleMethod(String name, Class<?>... parameterTypes) {
        try {
            Method method = TYPE.getDeclaredMethod(name, parameterTypes);
            if (!method.trySetAccessible()) {
                throw new IllegalStateException("Descriptor validation seam is inaccessible");
            }
            return method;
        } catch (NoSuchMethodException unavailable) {
            throw new ExceptionInInitializerError(unavailable);
        }
    }

    private static <T> T invoke(Method method, Class<T> resultType, Object... arguments) {
        try {
            Object result = method.invoke(null, arguments);
            return resultType == Void.class ? null : resultType.cast(result);
        } catch (IllegalAccessException inaccessible) {
            throw new IllegalStateException("Descriptor validation seam is inaccessible", inaccessible);
        } catch (InvocationTargetException failed) {
            Throwable cause = failed.getCause();
            if (cause instanceof RuntimeException runtimeFailure) {
                throw runtimeFailure;
            }
            if (cause instanceof Error error) {
                throw error;
            }
            throw new IllegalStateException("Descriptor validation seam failed", cause);
        }
    }
}
