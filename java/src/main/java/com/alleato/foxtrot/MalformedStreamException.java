package com.alleato.foxtrot;

/**
 * Thrown when an FXS1 stream cannot be parsed: a bad header (wrong magic, unknown
 * variant, short input, or zero chunk size), a header that disagrees with a
 * caller-supplied variant, or a segment too short to hold its 16-byte tag.
 *
 * <p>This is distinct from {@link AuthenticationException}, which signals a tag
 * mismatch on a well-formed segment.
 */
public class MalformedStreamException extends Exception {
    public MalformedStreamException(String message) {
        super(message);
    }
}
