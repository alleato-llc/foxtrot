package com.alleato.foxtrot;

/**
 * Thrown when AEAD authentication fails on open (wrong key, AAD, or tampering).
 * No plaintext is produced when this is thrown.
 */
public class AuthenticationException extends Exception {
    public AuthenticationException(String message) {
        super(message);
    }
}
