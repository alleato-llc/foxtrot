{-# LANGUAGE BangPatterns #-}

-- | A from-scratch Poly1305 one-time MAC (RFC 8439), verified against the RFC
-- test vectors. Arithmetic is modulo 2^130-5 in five 26-bit limbs (the standard
-- reference representation).
--
-- Poly1305 is a ONE-TIME MAC: each key must authenticate exactly one message.
-- The 'Poly1305' value is incremental; 'mac' is the one-shot wrapper. This is
-- the Haskell port of the foxtrot reference (Rust) poly1305 module.
module Foxtrot.Poly1305
  ( Poly1305
  , new
  , update
  , finalize
  , mac
  ) where

import           Data.Bits       (complement, shiftL, shiftR, (.&.), (.|.))
import qualified Data.ByteString as B
import           Data.Word       (Word32, Word64, Word8)

mask26 :: Word32
mask26 = 0x3ffffff

-- | Incremental Poly1305 state. Feed bytes with 'update', read the tag with
-- 'finalize'.
data Poly1305 = Poly1305
  { pR      :: !(Word32, Word32, Word32, Word32, Word32) -- clamped key r
  , pS      :: !(Word32, Word32, Word32, Word32)         -- r1..r4 each times 5
  , pH      :: !(Word32, Word32, Word32, Word32, Word32) -- accumulator
  , pPad    :: !B.ByteString                             -- key's high half s (16 bytes)
  , pBuffer :: !B.ByteString                             -- pending < 16 bytes
  }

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

-- | Start a MAC under the 32-byte one-time key (r in the low 16 bytes, s in the
-- high 16).
new :: B.ByteString -> Poly1305
new key =
  let t0 = le32 key 0
      t1 = le32 key 4
      t2 = le32 key 8
      t3 = le32 key 12
      r0 = t0 .&. 0x3ffffff
      r1 = ((t0 `shiftR` 26) .|. (t1 `shiftL` 6)) .&. 0x3ffff03
      r2 = ((t1 `shiftR` 20) .|. (t2 `shiftL` 12)) .&. 0x3ffc0ff
      r3 = ((t2 `shiftR` 14) .|. (t3 `shiftL` 18)) .&. 0x3f03fff
      r4 = (t3 `shiftR` 8) .&. 0x00fffff
  in Poly1305
       { pR = (r0, r1, r2, r3, r4)
       , pS = (r1 * 5, r2 * 5, r3 * 5, r4 * 5)
       , pH = (0, 0, 0, 0, 0)
       , pPad = B.take 16 (B.drop 16 key)
       , pBuffer = B.empty
       }

m :: Word32 -> Word32 -> Word64
m a b = fromIntegral a * fromIntegral b

-- Absorb one block of 1..16 bytes. A full 16-byte block adds 2^128; a shorter
-- (final) block puts the 1 bit just past its last byte.
absorb :: Poly1305 -> B.ByteString -> Poly1305
absorb p chunk =
  let (r0, r1, r2, r3, r4) = pR p
      (s1, s2, s3, s4)     = pS p
      (g0, g1, g2, g3, g4) = pH p
      n     = B.length chunk
      blk   = chunk `B.append` B.singleton 1 `B.append` B.replicate (16 - n) 0
      t0    = le32 blk 0
      t1    = le32 blk 4
      t2    = le32 blk 8
      t3    = le32 blk 12
      hibit = fromIntegral (B.index blk 16) :: Word32

      h0 = g0 + (t0 .&. mask26)
      h1 = g1 + (((t0 `shiftR` 26) .|. (t1 `shiftL` 6)) .&. mask26)
      h2 = g2 + (((t1 `shiftR` 20) .|. (t2 `shiftL` 12)) .&. mask26)
      h3 = g3 + (((t2 `shiftR` 14) .|. (t3 `shiftL` 18)) .&. mask26)
      h4 = g4 + ((t3 `shiftR` 8) .|. (hibit `shiftL` 24))

      d0 = m h0 r0 + m h1 s4 + m h2 s3 + m h3 s2 + m h4 s1
      d1 = m h0 r1 + m h1 r0 + m h2 s4 + m h3 s3 + m h4 s2
      d2 = m h0 r2 + m h1 r1 + m h2 r0 + m h3 s4 + m h4 s3
      d3 = m h0 r3 + m h1 r2 + m h2 r1 + m h3 r0 + m h4 s4
      d4 = m h0 r4 + m h1 r3 + m h2 r2 + m h3 r1 + m h4 r0

      c0  = fromIntegral (d0 `shiftR` 26) :: Word32
      e0  = fromIntegral d0 .&. mask26
      d1' = d1 + fromIntegral c0
      c1  = fromIntegral (d1' `shiftR` 26) :: Word32
      e1  = fromIntegral d1' .&. mask26
      d2' = d2 + fromIntegral c1
      c2  = fromIntegral (d2' `shiftR` 26) :: Word32
      e2  = fromIntegral d2' .&. mask26
      d3' = d3 + fromIntegral c2
      c3  = fromIntegral (d3' `shiftR` 26) :: Word32
      e3  = fromIntegral d3' .&. mask26
      d4' = d4 + fromIntegral c3
      c4  = fromIntegral (d4' `shiftR` 26) :: Word32
      e4  = fromIntegral d4' .&. mask26
      f0  = e0 + c4 * 5
      cf  = f0 `shiftR` 26
      f0' = f0 .&. mask26
      f1  = e1 + cf
  in p { pH = (f0', f1, e2, e3, e4) }

-- | Feed message bytes. Full 16-byte blocks are absorbed immediately; a
-- remainder is buffered until the next call or 'finalize'.
update :: Poly1305 -> B.ByteString -> Poly1305
update p0 dat0 =
  let buffered = pBuffer p0
  in if not (B.null buffered)
       then
         let take' = min (16 - B.length buffered) (B.length dat0)
             (h, t) = B.splitAt take' dat0
             buf' = buffered `B.append` h
         in if B.length buf' < 16
              then p0 { pBuffer = buf' }
              else drain (absorb p0 buf') { pBuffer = B.empty } t
       else drain p0 dat0
  where
    drain p dat
      | B.length dat >= 16 =
          let (h, t) = B.splitAt 16 dat
          in drain (absorb p h) t
      | B.null dat = p
      | otherwise = p { pBuffer = dat }

-- | Absorb any buffered final block and return the 16-byte tag.
finalize :: Poly1305 -> B.ByteString
finalize p0 =
  let p = if B.null (pBuffer p0) then p0 else absorb p0 (pBuffer p0)
      (i0, i1, i2, i3, i4) = pH p

      c1 = i1 `shiftR` 26
      h1a = i1 .&. mask26
      h2a = i2 + c1
      c2 = h2a `shiftR` 26
      h2b = h2a .&. mask26
      h3a = i3 + c2
      c3 = h3a `shiftR` 26
      h3b = h3a .&. mask26
      h4a = i4 + c3
      c4 = h4a `shiftR` 26
      h4b = h4a .&. mask26
      h0a = i0 + c4 * 5
      c0 = h0a `shiftR` 26
      h0b = h0a .&. mask26
      h1b = h1a + c0

      -- g = h - p (subtract 2^130-5); keep g if h >= p.
      gg0 = h0b + 5
      gc0 = gg0 `shiftR` 26
      g0 = gg0 .&. mask26
      gg1 = h1b + gc0
      gc1 = gg1 `shiftR` 26
      g1 = gg1 .&. mask26
      gg2 = h2b + gc1
      gc2 = gg2 `shiftR` 26
      g2 = gg2 .&. mask26
      gg3 = h3b + gc2
      gc3 = gg3 `shiftR` 26
      g3 = gg3 .&. mask26
      g4 = h4b + gc3 - (1 `shiftL` 26) -- Word32 subtraction wraps

      maskBit = (g4 `shiftR` 31) - 1 -- all-ones if h >= p (use g), else 0
      nmask = complement maskBit
      sg0 = g0 .&. maskBit
      sg1 = g1 .&. maskBit
      sg2 = g2 .&. maskBit
      sg3 = g3 .&. maskBit
      sg4 = g4 .&. maskBit
      o0 = (h0b .&. nmask) .|. sg0
      o1 = (h1b .&. nmask) .|. sg1
      o2 = (h2b .&. nmask) .|. sg2
      o3 = (h3b .&. nmask) .|. sg3
      o4 = (h4b .&. nmask) .|. sg4

      -- Pack the 26-bit limbs into 32-bit words.
      p0w = o0 .|. (o1 `shiftL` 26)
      p1w = (o1 `shiftR` 6) .|. (o2 `shiftL` 20)
      p2w = (o2 `shiftR` 12) .|. (o3 `shiftL` 14)
      p3w = (o3 `shiftR` 18) .|. (o4 `shiftL` 8)

      pad = pPad p
      -- tag = (h + s) mod 2^128.
      f0 = fromIntegral p0w + fromIntegral (le32 pad 0) :: Word64
      r0 = fromIntegral f0 :: Word32
      f1 = fromIntegral p1w + fromIntegral (le32 pad 4) + (f0 `shiftR` 32) :: Word64
      r1 = fromIntegral f1 :: Word32
      f2 = fromIntegral p2w + fromIntegral (le32 pad 8) + (f1 `shiftR` 32) :: Word64
      r2 = fromIntegral f2 :: Word32
      f3 = fromIntegral p3w + fromIntegral (le32 pad 12) + (f2 `shiftR` 32) :: Word64
      r3 = fromIntegral f3 :: Word32
  in B.pack (concatMap word32ToLE [r0, r1, r2, r3])

-- | Compute the 16-byte Poly1305 tag of @msg@ under the 32-byte one-time key.
mac :: B.ByteString -> B.ByteString -> B.ByteString
mac key msg = finalize (update (new key) msg)
