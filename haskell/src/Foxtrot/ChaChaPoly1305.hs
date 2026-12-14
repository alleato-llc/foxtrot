{-# LANGUAGE BangPatterns #-}

-- | The from-scratch ChaCha-Poly1305 AEAD family (RFC 8439 section 2.8, plus the
-- reduced-round and XChaCha20 variants), built from "Foxtrot.ChaCha" and
-- "Foxtrot.Poly1305".
--
-- All variants share one construction: the cipher mints a fresh one-time
-- Poly1305 key per message (keystream block 0), encrypts from block 1, and
-- authenticates the associated data and ciphertext together. The 'Variant' only
-- changes how the keystream is produced; Poly1305 itself is unaffected.
-- ChaCha20Poly1305 is the standard (RFC 8439) and XChaCha20Poly1305 is the
-- IETF-draft extended-nonce construction, both verified against published
-- vectors; the ChaCha8/12 variants are nonstandard with no official vectors.
--
-- 'seal' returns the ciphertext and 16-byte tag; 'open' verifies in constant
-- time and returns @Either String@ rather than throwing. This is the Haskell
-- port of the foxtrot reference (Rust).
module Foxtrot.ChaChaPoly1305
  ( Variant (..)
  , nonceSize
  , keySize
  , tagSize
  , maxMessageLen
  , messageTooLong
  , checkLen
  , seal
  , open
  ) where

import           Data.Bits           (xor, (.&.), (.|.))
import qualified Data.ByteString     as B
import           Data.Word           (Word64, Word8)

import qualified Foxtrot.ChaCha      as C
import qualified Foxtrot.Poly1305    as P

keySize :: Int
keySize = 32

tagSize :: Int
tagSize = 16

-- | The longest message one 'seal' or 'open' can take, in bytes: 2^38 - 64, the
-- RFC 8439 limit. The data is encrypted from keystream block 1 and the block
-- counter is 32 bits, so 2^32 - 1 blocks of 64 bytes is all there is; a longer
-- message would wrap the counter to 0 and reuse keystream, including the block
-- the one-time Poly1305 key comes from. An 'Integer' so it means the same on a
-- 32-bit platform, where no ByteString can reach it.
maxMessageLen :: Integer
maxMessageLen = 2 ^ (38 :: Int) - 64

-- | The error 'seal' and 'open' return for a message longer than
-- 'maxMessageLen' (this port's errors are strings; this one is exported so a
-- caller can tell it apart).
messageTooLong :: String
messageTooLong = "message too long"

-- | Refuse a message the 32-bit block counter cannot cover. Takes an 'Integer'
-- so the boundary can be tested without allocating the message.
checkLen :: Integer -> Either String ()
checkLen len
  | len > maxMessageLen = Left messageTooLong
  | otherwise           = Right ()

-- | A member of the ChaCha-Poly1305 family. The constructor order is the
-- cross-port variant index: 0=ChaCha8, 1=ChaCha12, 2=ChaCha20, 3=XChaCha20.
data Variant
  = ChaCha8Poly1305   -- ^ 8-round ChaCha (12-byte nonce). Nonstandard.
  | ChaCha12Poly1305  -- ^ 12-round ChaCha (12-byte nonce). Nonstandard.
  | ChaCha20Poly1305  -- ^ the standard, RFC 8439 (12-byte nonce).
  | XChaCha20Poly1305 -- ^ the extended-nonce variant (24-byte nonce).
  deriving (Eq, Show, Enum, Bounded)

-- | The nonce length the variant expects (12, or 24 for XChaCha20).
nonceSize :: Variant -> Int
nonceSize XChaCha20Poly1305 = 24
nonceSize _                 = 12

variantRounds :: Variant -> C.Rounds
variantRounds ChaCha8Poly1305  = C.Rounds8
variantRounds ChaCha12Poly1305 = C.Rounds12
variantRounds _                = C.Rounds20

-- Resolve a variant and caller nonce to the inner (key, 12-byte nonce, rounds)
-- actually fed to ChaCha. For XChaCha20 it runs the HChaCha20 derivation.
resolve :: Variant -> B.ByteString -> B.ByteString
        -> Either String (B.ByteString, B.ByteString, C.Rounds)
resolve v key nonce
  | B.length nonce /= nonceSize v = Left "incorrect nonce length for variant"
  | v == XChaCha20Poly1305 =
      let innerKey   = C.hchacha20 key (B.take 16 nonce)
          innerNonce = B.replicate 4 0 `B.append` B.drop 16 nonce
      in Right (innerKey, innerNonce, C.Rounds20)
  | otherwise = Right (key, nonce, variantRounds v)

-- The one-time Poly1305 key: the first 32 bytes of keystream block 0.
polyKey :: B.ByteString -> B.ByteString -> C.Rounds -> B.ByteString
polyKey key nonce rounds = B.take 32 (C.block key 0 nonce rounds)

u64le :: Int -> B.ByteString
u64le n = B.pack [ fromIntegral (w `divPow` k) .&. 0xff | k <- [0,1,2,3,4,5,6,7] ]
  where
    w = fromIntegral n :: Word64
    divPow x j = x `div` (256 ^ (j :: Int))

pad16 :: Int -> B.ByteString
pad16 len = B.replicate ((16 - len `mod` 16) `mod` 16) 0

-- Authenticate aad and ciphertext the RFC way, fed incrementally:
-- aad || pad16 || ciphertext || pad16 || u64le(len aad) || u64le(len ct).
computeTag :: B.ByteString -> B.ByteString -> B.ByteString -> B.ByteString
computeTag otk aad ciphertext =
  let lens = u64le (B.length aad) `B.append` u64le (B.length ciphertext)
      p0   = P.new otk
      p1   = P.update p0 aad
      p2   = P.update p1 (pad16 (B.length aad))
      p3   = P.update p2 ciphertext
      p4   = P.update p3 (pad16 (B.length ciphertext))
      p5   = P.update p4 lens
  in P.finalize p5

-- | Encrypt and authenticate, returning @(ciphertext, tag)@ or an error if the
-- nonce length is wrong for the variant or the plaintext is longer than
-- 'maxMessageLen' (checked first).
seal :: Variant -> B.ByteString -> B.ByteString -> B.ByteString -> B.ByteString
     -> Either String (B.ByteString, B.ByteString)
seal v key nonce aad plaintext = do
  checkLen (fromIntegral (B.length plaintext))
  (k, n, rounds) <- resolve v key nonce
  let otk        = polyKey k n rounds
      ciphertext = C.apply k 1 n rounds plaintext
      tag        = computeTag otk aad ciphertext
  Right (ciphertext, tag)

-- | Verify and decrypt, returning the plaintext or an error. The tag compare is
-- constant time; on mismatch it returns @Left@ and emits no plaintext. A
-- ciphertext (excluding the tag) longer than 'maxMessageLen' is refused first.
open :: Variant -> B.ByteString -> B.ByteString -> B.ByteString -> B.ByteString
     -> B.ByteString -> Either String B.ByteString
open v key nonce aad ciphertext tag = do
  checkLen (fromIntegral (B.length ciphertext))
  (k, n, rounds) <- resolve v key nonce
  let otk      = polyKey k n rounds
      expected = computeTag otk aad ciphertext
  if constantTimeEq expected tag
    then Right (C.apply k 1 n rounds ciphertext)
    else Left "message authentication failed"

-- Constant-time equality over two byte strings of equal length. Differing
-- lengths are unequal (cheaply, since a length mismatch is not secret here).
constantTimeEq :: B.ByteString -> B.ByteString -> Bool
constantTimeEq a b
  | B.length a /= B.length b = False
  | otherwise = B.foldl' (\acc w -> acc .|. w) 0 (B.packZipWith xor a b) == 0
