package com.alleato.foxtrot;

/**
 * Thrown when a message is longer than {@link ChaChaPoly1305#MAX_MESSAGE_LEN}, so
 * the 32-bit block counter would wrap and reuse keystream.
 *
 * <p>Unchecked, like the {@link IllegalArgumentException} the AEAD already throws
 * for a wrong key or nonce length: a Java array cannot exceed about 2^31 bytes,
 * far below the limit, so callers are not made to handle a case that cannot
 * happen. The check exists for parity with the other ports.
 */
public class MessageTooLongException extends IllegalArgumentException {
    public MessageTooLongException(String message) {
        super(message);
    }
}
