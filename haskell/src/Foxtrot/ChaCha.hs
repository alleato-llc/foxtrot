{-# LANGUAGE BangPatterns #-}

-- | A from-scratch ChaCha stream cipher (RFC 8439). It is a pure ARX design
-- (add / rotate / xor) with no lookup tables. The round count is selectable:
-- 'Rounds20' is the standard ChaCha20 (verified against the RFC test vectors);
-- 'Rounds12' and 'Rounds8' are reduced-round speed variants with smaller
-- security margins and no official test vectors. 'hchacha20' derives a subkey
-- for the XChaCha20 extended-nonce construction.
--
-- This is the Haskell port of the foxtrot reference (Rust) chacha module.
module Foxtrot.ChaCha
  ( Rounds (..)
  , block
  , apply
  , hchacha20
  ) where

import           Data.Bits        (rotateL, shiftL, shiftR, xor, (.&.), (.|.))
import qualified Data.ByteString  as B
import           Data.Word        (Word32, Word8)

-- | The ChaCha round count. The value is the round count; internally it runs as
-- half that many column+diagonal double-rounds.
data Rounds = Rounds8 | Rounds12 | Rounds20
  deriving (Eq, Show)

roundCount :: Rounds -> Int
roundCount Rounds8  = 8
roundCount Rounds12 = 12
roundCount Rounds20 = 20

-- | The four ChaCha constants: the ASCII of "expand 32-byte k", little-endian.
constants :: (Word32, Word32, Word32, Word32)
constants = (0x61707865, 0x3320646e, 0x79622d32, 0x6b206574)

-- A 16-word ChaCha state as a strict tuple-free list is awkward; we carry it as
-- a flat record of 16 strict fields via an unboxed-style approach. For clarity
-- and to keep the hot path strict we use a strict 16-tuple newtype.
data St = St
  !Word32 !Word32 !Word32 !Word32
  !Word32 !Word32 !Word32 !Word32
  !Word32 !Word32 !Word32 !Word32
  !Word32 !Word32 !Word32 !Word32

le32 :: B.ByteString -> Int -> Word32
le32 bs i =
  fromIntegral (B.index bs i)
    .|. (fromIntegral (B.index bs (i + 1)) `shiftL` 8)
    .|. (fromIntegral (B.index bs (i + 2)) `shiftL` 16)
    .|. (fromIntegral (B.index bs (i + 3)) `shiftL` 24)

word32ToLE :: Word32 -> [Word8]
word32ToLE w =
  [ fromIntegral w
  , fromIntegral (w `shiftR` 8)
  , fromIntegral (w `shiftR` 16)
  , fromIntegral (w `shiftR` 24)
  ]

quarterRound :: Word32 -> Word32 -> Word32 -> Word32
             -> (Word32, Word32, Word32, Word32)
quarterRound a0 b0 c0 d0 =
  let a1 = a0 + b0
      d1 = rotateL (d0 `xor` a1) 16
      c1 = c0 + d1
      b1 = rotateL (b0 `xor` c1) 12
      a2 = a1 + b1
      d2 = rotateL (d1 `xor` a2) 8
      c2 = c1 + d2
      b2 = rotateL (b1 `xor` c2) 7
  in (a2, b2, c2, d2)

doubleRound :: St -> St
doubleRound (St s0 s1 s2 s3 s4 s5 s6 s7 s8 s9 s10 s11 s12 s13 s14 s15) =
  let (c0, c4, c8, c12)  = quarterRound s0 s4 s8 s12
      (c1, c5, c9, c13)  = quarterRound s1 s5 s9 s13
      (c2, c6, c10, c14) = quarterRound s2 s6 s10 s14
      (c3, c7, c11, c15) = quarterRound s3 s7 s11 s15
      (d0, d5, d10, d15) = quarterRound c0 c5 c10 c15
      (d1, d6, d11, d12) = quarterRound c1 c6 c11 c12
      (d2, d7, d8, d13)  = quarterRound c2 c7 c8 c13
      (d3, d4, d9, d14)  = quarterRound c3 c4 c9 c14
  in St d0 d1 d2 d3 d4 d5 d6 d7 d8 d9 d10 d11 d12 d13 d14 d15

permute :: Int -> St -> St
permute n = go (n `div` 2)
  where
    go 0 st = st
    go !k st = go (k - 1) (doubleRound st)

addStates :: St -> St -> [Word32]
addStates (St a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 a13 a14 a15)
          (St b0 b1 b2 b3 b4 b5 b6 b7 b8 b9 b10 b11 b12 b13 b14 b15) =
  [ a0 + b0, a1 + b1, a2 + b2, a3 + b3
  , a4 + b4, a5 + b5, a6 + b6, a7 + b7
  , a8 + b8, a9 + b9, a10 + b10, a11 + b11
  , a12 + b12, a13 + b13, a14 + b14, a15 + b15
  ]

-- Build the initial state from a 32-byte key, a 32-bit counter, and a 12-byte
-- nonce.
initState :: B.ByteString -> Word32 -> B.ByteString -> St
initState key counter nonce =
  let (c0, c1, c2, c3) = constants
  in St
       c0 c1 c2 c3
       (le32 key 0)  (le32 key 4)  (le32 key 8)  (le32 key 12)
       (le32 key 16) (le32 key 20) (le32 key 24) (le32 key 28)
       counter
       (le32 nonce 0) (le32 nonce 4) (le32 nonce 8)

-- | Produce one 64-byte keystream block for the key, 32-bit block counter,
-- 96-bit nonce, and round count.
block :: B.ByteString -> Word32 -> B.ByteString -> Rounds -> B.ByteString
block key counter nonce rounds =
  let st      = initState key counter nonce
      worked  = permute (roundCount rounds) st
      outWords = addStates worked st
  in B.pack (concatMap word32ToLE outWords)

-- | XOR ChaCha keystream into data, starting at @counter@. Encryption and
-- decryption are the same operation; returns the transformed bytes.
apply :: B.ByteString -> Word32 -> B.ByteString -> Rounds -> B.ByteString -> B.ByteString
apply key counter nonce rounds = B.concat . go 0
  where
    go !blk dat
      | B.null dat = []
      | otherwise =
          let ks       = block key (counter + blk) nonce rounds
              n        = min (B.length dat) 64
              (h, t)   = B.splitAt n dat
              chunk    = B.packZipWith xor h (B.take n ks)
          in chunk : go (blk + 1) t

-- | Derive a 256-bit subkey from the key and a 16-byte nonce, for the XChaCha20
-- extended-nonce construction. It runs the 20-round ChaCha permutation on
-- constants||key||nonce and returns the eight words that do not contain the key
-- (0..4 and 12..16), WITHOUT the final feed-forward add. Always 20 rounds.
hchacha20 :: B.ByteString -> B.ByteString -> B.ByteString
hchacha20 key nonce =
  let (c0, c1, c2, c3) = constants
      st = St
             c0 c1 c2 c3
             (le32 key 0)  (le32 key 4)  (le32 key 8)  (le32 key 12)
             (le32 key 16) (le32 key 20) (le32 key 24) (le32 key 28)
             (le32 nonce 0) (le32 nonce 4) (le32 nonce 8) (le32 nonce 12)
      St w0 w1 w2 w3 _ _ _ _ _ _ _ _ w12 w13 w14 w15 = permute 20 st
  in B.pack (concatMap word32ToLE [w0, w1, w2, w3, w12, w13, w14, w15])
