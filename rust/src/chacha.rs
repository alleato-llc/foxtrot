//! ChaCha stream cipher (RFC 8439), implemented from scratch. Like Threefish it
//! is a pure ARX design (add / rotate / xor), so it has no lookup tables and a
//! straightforward implementation behaves in constant time on typical hardware.
//!
//! The round count is selectable via [`Rounds`]: [`Rounds::Twenty`] is the
//! standard ChaCha20 (RFC 8439, verified against the RFC's test vectors);
//! [`Rounds::Twelve`] and [`Rounds::Eight`] are reduced-round speed variants with
//! smaller security margins and no official test vectors.
//!
//! [`hchacha20`] derives a subkey for the XChaCha20 extended-nonce construction.
//!
//! This is the cipher half of the ChaCha-Poly1305 AEAD family.

/// The four ChaCha constants: the ASCII of "expand 32-byte k", little-endian.
const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// ChaCha round count. ChaCha20 is the standard (RFC 8439); ChaCha12 and ChaCha8
/// are reduced-round speed variants with smaller security margins. The value is
/// the round count; internally it is run as half that many column+diagonal
/// double-rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rounds {
    /// 8 rounds (4 double-rounds). Reduced margin; nonstandard, no official vectors.
    Eight,
    /// 12 rounds (6 double-rounds). Reduced margin; nonstandard, no official vectors.
    Twelve,
    /// 20 rounds (10 double-rounds). The standard ChaCha20 (RFC 8439).
    Twenty,
}

impl Rounds {
    /// The number of column+diagonal double-rounds (half the round count).
    const fn double_rounds(self) -> usize {
        match self {
            Rounds::Eight => 4,
            Rounds::Twelve => 6,
            Rounds::Twenty => 10,
        }
    }
}

/// One ChaCha quarter-round on four words of the state.
#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// Apply `double_rounds` column+diagonal double-rounds to the working state.
#[inline]
fn permute(working: &mut [u32; 16], double_rounds: usize) {
    for _ in 0..double_rounds {
        // Column rounds.
        quarter_round(working, 0, 4, 8, 12);
        quarter_round(working, 1, 5, 9, 13);
        quarter_round(working, 2, 6, 10, 14);
        quarter_round(working, 3, 7, 11, 15);
        // Diagonal rounds.
        quarter_round(working, 0, 5, 10, 15);
        quarter_round(working, 1, 6, 11, 12);
        quarter_round(working, 2, 7, 8, 13);
        quarter_round(working, 3, 4, 9, 14);
    }
}

/// Load four little-endian bytes into a word.
#[inline]
fn le_word(chunk: &[u8]) -> u32 {
    u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
}

/// The ChaCha block function: produce one 64-byte keystream block for the key,
/// 32-bit block counter, 96-bit nonce, and round count.
pub fn block(key: &[u8; 32], counter: u32, nonce: &[u8; 12], rounds: Rounds) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0..4].copy_from_slice(&CONSTANTS);
    for (i, chunk) in key.chunks_exact(4).enumerate() {
        state[4 + i] = le_word(chunk);
    }
    state[12] = counter;
    for (i, chunk) in nonce.chunks_exact(4).enumerate() {
        state[13 + i] = le_word(chunk);
    }

    let mut working = state;
    permute(&mut working, rounds.double_rounds());

    let mut out = [0u8; 64];
    for (i, word) in working.iter().enumerate() {
        let sum = word.wrapping_add(state[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&sum.to_le_bytes());
    }
    out
}

/// Apply ChaCha to `data` in place, starting at `counter`. Encryption and
/// decryption are the same operation (xor with the keystream).
pub fn apply(key: &[u8; 32], counter: u32, nonce: &[u8; 12], rounds: Rounds, data: &mut [u8]) {
    for (i, chunk) in data.chunks_mut(64).enumerate() {
        let ks = block(key, counter.wrapping_add(i as u32), nonce, rounds);
        for (d, k) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= *k;
        }
    }
}

/// HChaCha20: derive a 256-bit subkey from the key and a 16-byte nonce, for the
/// XChaCha20 extended-nonce construction. Runs the 20-round ChaCha permutation on
/// `constants || key || nonce` and returns the eight words that do not contain
/// the key (0..4 and 12..16), WITHOUT the final feed-forward add. Always 20
/// rounds (the "20" in HChaCha20 / XChaCha20).
pub fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut state = [0u32; 16];
    state[0..4].copy_from_slice(&CONSTANTS);
    for (i, chunk) in key.chunks_exact(4).enumerate() {
        state[4 + i] = le_word(chunk);
    }
    for (i, chunk) in nonce.chunks_exact(4).enumerate() {
        state[12 + i] = le_word(chunk);
    }

    let mut working = state;
    permute(&mut working, Rounds::Twenty.double_rounds());

    let mut out = [0u8; 32];
    let words = [
        working[0],
        working[1],
        working[2],
        working[3],
        working[12],
        working[13],
        working[14],
        working[15],
    ];
    for (i, word) in words.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests;
