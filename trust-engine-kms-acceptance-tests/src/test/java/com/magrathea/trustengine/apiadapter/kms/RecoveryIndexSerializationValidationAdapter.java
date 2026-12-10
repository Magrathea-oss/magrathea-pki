package com.magrathea.trustengine.apiadapter.kms;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

/** Reflection bridge to the package-private recovery-index text serializer. */
final class RecoveryIndexSerializationValidationAdapter {
    private static final Class<?> TYPE = loadType();
    private static final Object DELEGATE = createDelegate();
    private static final Method WRITE_STRING = accessibleMethod(
            "writeString", DataOutputStream.class, String.class, int.class, String.class);
    private static final Method READ_STRING = accessibleMethod(
            "readString", DataInputStream.class, int.class, String.class);

    private RecoveryIndexSerializationValidationAdapter() {}

    static String readString(DataInputStream input, int maximumBytes, String role)
            throws IOException {
        try {
            return (String) READ_STRING.invoke(DELEGATE, input, maximumBytes, role);
        } catch (IllegalAccessException inaccessible) {
            throw new IllegalStateException(
                    "Recovery-index serializer is inaccessible", inaccessible);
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
            throw new IOException("Recovery-index string decoding failed", cause);
        }
    }

    static void writeString(DataOutputStream output, String value, int maximumBytes, String role)
            throws IOException {
        try {
            WRITE_STRING.invoke(DELEGATE, output, value, maximumBytes, role);
        } catch (IllegalAccessException inaccessible) {
            throw new IllegalStateException("Recovery-index serializer is inaccessible", inaccessible);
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
            throw new IOException("Recovery-index string encoding failed", cause);
        }
    }

    private static Class<?> loadType() {
        try {
            return Class.forName(
                    "com.magrathea.trustengine.infrastructure.kms.lifecycle.RecoveryIndexSerializer");
        } catch (ClassNotFoundException unavailable) {
            throw new ExceptionInInitializerError(unavailable);
        }
    }

    private static Object createDelegate() {
        try {
            Constructor<?> constructor = TYPE.getDeclaredConstructor(boolean.class);
            if (!constructor.trySetAccessible()) {
                throw new IllegalStateException("Recovery-index serializer is inaccessible");
            }
            return constructor.newInstance(true);
        } catch (ReflectiveOperationException unavailable) {
            throw new ExceptionInInitializerError(unavailable);
        }
    }

    private static Method accessibleMethod(String name, Class<?>... parameterTypes) {
        try {
            Method method = TYPE.getDeclaredMethod(name, parameterTypes);
            if (!method.trySetAccessible()) {
                throw new IllegalStateException("Recovery-index string method is inaccessible");
            }
            return method;
        } catch (NoSuchMethodException unavailable) {
            throw new ExceptionInInitializerError(unavailable);
        }
    }
}
