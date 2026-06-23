{-# LANGUAGE BangPatterns #-}

-- | Decrypt ("pull") side of libsodium's
-- @crypto_secretstream_xchacha20poly1305@.
--
-- This is interop, not a foxtrot format: it lets @foxtrot decrypt@ read files
-- produced by libsodium's secretstream. It adds NO new cryptography. It reuses
-- foxtrot's existing primitives ('Foxtrot.ChaCha.hchacha20', the ChaCha20
-- keystream via 'Foxtrot.ChaCha.block'/'Foxtrot.ChaCha.apply', and the
-- incremental 'Foxtrot.Poly1305'); only the libsodium-specific per-message
-- framing and the rolling nonce/rekey state machine live here.
--
-- secretstream is a streaming API, not a fixed file container: it defines a
-- 24-byte header and a sequence of messages, but not how a file lays them out.
-- The common convention (and what the CLI assumes) is fixed-size messages, so
-- the caller drives 'pull' one stored message at a time and is told the chunk
-- size out of band.
--
-- Decrypt only: foxtrot does not produce secretstream files. This is the
-- Haskell port of the Rust reference @secretstream@ module.
module Foxtrot.SecretStream
  ( PullState
  , initPull
  , pull
  , headerLen
  , aLen
  , tagMessage
  , tagPush
  , tagRekey
  , tagFinal
  ) where

import           Data.Bits        (shiftL, shiftR, xor, (.&.), (.|.))
import qualified Data.ByteString  as B
import           Data.Word        (Word32, Word8)

import qualified Foxtrot.ChaCha   as C
import qualified Foxtrot.Poly1305 as P

-- | secretstream header length (a 24-byte init nonce).
headerLen :: Int
headerLen = 24

-- | Per-message overhead: a 1-byte encrypted tag plus the 16-byte Poly1305 tag.
aLen :: Int
aLen = 17

-- | Normal message tag.
tagMessage :: Word8
tagMessage = 0x00

-- | "Push" tag: marks a logical boundary; no special handling on decrypt.
tagPush :: Word8
tagPush = 0x01

-- | Rekey tag: the key is ratcheted after this message.
tagRekey :: Word8
tagRekey = 0x02

-- | Final tag: the last message of the stream.
tagFinal :: Word8
tagFinal = 0x03

-- | The pull (decrypt) half of a secretstream: the rolling subkey and 12-byte
-- ChaCha nonce (a 4-byte little-endian counter then the 8-byte inonce).
data PullState = PullState
  { psSubkey :: !B.ByteString -- 32 bytes
  , psNonce  :: !B.ByteString -- 12 bytes: counter (4) || inonce (8)
  }

-- | Initialize from the 32-byte key and the 24-byte stream header. The subkey
-- is @HChaCha20(key, header[0..16])@, the counter starts at 1, and the inonce
-- is @header[16..24]@. A wrong header length is a malformed-stream error.
initPull :: B.ByteString -> B.ByteString -> Either String PullState
initPull key header
  | B.length header /= headerLen = Left "input is not a valid secretstream"
  | otherwise =
      let subkey = C.hchacha20 key (B.take 16 header)
          inonce = B.take 8 (B.drop 16 header)
          nonce  = counterLE 1 `B.append` inonce
      in Right (PullState subkey nonce)

-- | Verify and decrypt one stored message (@encTag || ciphertext || mac@) with
-- the given associated data, returning @(plaintext, tag, nextState)@. The tag
-- is verified before any plaintext is produced; on mismatch this returns a
-- @Left@ auth error and no plaintext. Advances the rolling state, rekeying
-- after a 'tagRekey' (or 'tagFinal', which carries the rekey bit) message or a
-- counter wrap, exactly as libsodium does.
pull :: PullState -> B.ByteString -> B.ByteString
     -> Either String (B.ByteString, Word8, PullState)
pull st message ad
  | B.length message < aLen = Left "input is not a valid secretstream"
  | otherwise =
      let subkey = psSubkey st
          nonce  = psNonce st
          mlen   = B.length message - aLen
          encTag = B.head message
          ciphertext = B.take mlen (B.drop 1 message)
          macIn  = B.drop (1 + mlen) message

          -- One-time Poly1305 key: first 32 bytes of keystream block 0.
          otk = B.take 32 (C.block subkey 0 nonce C.Rounds20)
          poly0 = P.new otk

          -- aad || pad16 (AD is padded UP to a 16-byte boundary).
          adPad = (16 - B.length ad `mod` 16) `mod` 16
          poly1 = P.update (P.update poly0 ad) (B.replicate adPad 0)

          -- The 64-byte tag block: decrypt the tag byte (keystream at counter
          -- 1), then authenticate the block with the ciphertext tag byte
          -- restored, matching the push side.
          tagBlockIn = B.cons encTag (B.replicate 63 0)
          tagBlockKs = C.apply subkey 1 nonce C.Rounds20 tagBlockIn
          tag = B.head tagBlockKs
          tagBlockMac = B.cons encTag (B.drop 1 tagBlockKs)
          poly2 = P.update poly1 tagBlockMac

          -- ciphertext, then libsodium's secretstream padding. Note the
          -- asymmetry, verified against libsodium: the AD above is padded UP to
          -- a 16-byte boundary, but here the ciphertext pad is @mlen mod 16@
          -- (the REMAINDER), NOT @(16 - mlen mod 16)@. The length field is
          -- @64 + mlen@ (the tag block plus the message).
          ctPad = mlen `mod` 16
          poly3 = P.update (P.update poly2 ciphertext) (B.replicate ctPad 0)

          -- len(aad) || len(64 + mlen), each 8-byte little-endian.
          poly4 = P.update (P.update poly3 (le64 (B.length ad)))
                           (le64 (64 + mlen))

          expected = P.finalize poly4
      in if not (ctEq expected macIn)
           then Left "authentication failed"
           else
             let -- Decrypt the body (keystream from counter 2).
                 plaintext = C.apply subkey 2 nonce C.Rounds20 ciphertext

                 -- Roll the state: inonce ^= mac[0..8]; counter += 1 (LE).
                 inonce  = B.drop 4 nonce
                 inonce' = B.packZipWith xor inonce (B.take 8 expected)
                 counter = leToWord32 (B.take 4 nonce)
                 counter' = counter + 1
                 nonce'  = counterLE counter' `B.append` inonce'

                 st' = PullState subkey nonce'
                 -- Rekey after a REKEY (or FINAL) message, or a counter wrap.
                 stFinal = if tag .&. tagRekey /= 0 || counter' == 0
                             then rekey st'
                             else st'
             in Right (plaintext, tag, stFinal)

-- | Ratchet the key: derive a new subkey and inonce from a keystream block over
-- @subkey || inonce@, then reset the counter to 1.
rekey :: PullState -> PullState
rekey st =
  let subkey = psSubkey st
      nonce  = psNonce st
      inonce = B.drop 4 nonce
      buf    = subkey `B.append` inonce -- 40 bytes
      out    = C.apply subkey 0 nonce C.Rounds20 buf
      subkey' = B.take 32 out
      inonce' = B.take 8 (B.drop 32 out)
  in PullState subkey' (counterLE 1 `B.append` inonce')

-- 4-byte little-endian encoding of a 32-bit counter.
counterLE :: Word32 -> B.ByteString
counterLE w =
  B.pack
    [ fromIntegral w
    , fromIntegral (w `shiftR` 8)
    , fromIntegral (w `shiftR` 16)
    , fromIntegral (w `shiftR` 24)
    ]

leToWord32 :: B.ByteString -> Word32
leToWord32 bs =
  fromIntegral (B.index bs 0)
    .|. (fromIntegral (B.index bs 1) `shiftL` 8)
    .|. (fromIntegral (B.index bs 2) `shiftL` 16)
    .|. (fromIntegral (B.index bs 3) `shiftL` 24)

-- 8-byte little-endian encoding of a non-negative Int (length field).
le64 :: Int -> B.ByteString
le64 n = B.pack [ fromIntegral (n `shiftR` (8 * i)) | i <- [0 .. 7] ]

-- Constant-time, length-checked equality.
ctEq :: B.ByteString -> B.ByteString -> Bool
ctEq a b
  | B.length a /= B.length b = False
  | otherwise = B.foldr (\w acc -> acc .|. w) 0 (B.packZipWith xor a b) == (0 :: Word8)
