{-# LANGUAGE BangPatterns #-}

-- | FXS1 chunked streaming AEAD.
--
-- FXS1 is the STREAM construction (as used by age and libsodium's
-- secretstream), built on foxtrot's existing one-shot ChaCha-Poly1305 primitive
-- ("Foxtrot.ChaChaPoly1305"). It lets arbitrarily large inputs be encrypted and
-- decrypted in constant memory, on pipes, with each chunk authenticated before
-- its plaintext is released.
--
-- A file is @header || segment_0 || segment_1 || ... || segment_last@. The
-- 9-byte header is @"FXS1" || variant (1 byte) || chunkSize (u32 BE)@. From the
-- key and nonce a per-file subkey is derived with 'C.hchacha20', so per-chunk
-- nonces are a pure counter with no reuse risk. Each segment is one ordinary
-- 'A.seal' message over that subkey:
--
-- * The per-chunk round count is the variant's, except XChaCha20 maps to
--   20-round ChaCha20 (its "X" is already spent on the subkey step).
-- * The 12-byte per-chunk nonce is @counter (11 bytes BE) || lastFlag (1 byte)@,
--   where @lastFlag@ is @0x01@ on the final segment and @0x00@ otherwise.
-- * Segment 0 authenticates @header || userAad@ as its AAD; later segments use
--   empty AAD.
-- * On disk a segment is @chunkCiphertext || 16-byte tag@.
--
-- The one-shot 'A.seal' / 'A.open' remain the per-chunk primitive (and stay
-- pinned to the published RFC vectors); this layer only frames them. Truncation,
-- reordering, duplication, and splicing all change a nonce or drop the
-- @lastFlag@, so they fail a tag and are detected.
--
-- Two layers are exposed: pure chunk helpers ('encodeHeader', 'decodeHeader',
-- 'sealChunk', 'openChunk') for round-trips without IO, and an IO driver
-- ('streamEncrypt', 'streamDecrypt') that reads 64 KiB blocks from a 'Handle'
-- and writes to another in constant memory.
--
-- Educational and unaudited.
module Foxtrot.Stream
  ( -- * Constants
    magic
  , chunkSize
  , headerLen
  , tagLen
    -- * Header
  , Header (..)
  , encodeHeader
  , decodeHeader
    -- * Pure chunk helpers
  , deriveSubkey
  , chunkVariant
  , chunkNonce
  , sealChunk
  , openChunk
    -- * IO streaming driver
  , streamEncrypt
  , streamDecrypt
  ) where

import           Data.Bits              (shiftR, (.&.))
import qualified Data.ByteString        as B
import           Data.Word              (Word32, Word64, Word8)
import           System.IO              (Handle)

import qualified Foxtrot.ChaCha         as C
import qualified Foxtrot.ChaChaPoly1305 as A

-- | The FXS1 header magic: ASCII "FXS1".
magic :: B.ByteString
magic = B.pack [0x46, 0x58, 0x53, 0x31]

-- | The plaintext bytes per full chunk. The reference and all ports use 64 KiB.
chunkSize :: Int
chunkSize = 65536

-- | The FXS1 header length in bytes (@magic || variant || chunkSize@).
headerLen :: Int
headerLen = 9

-- | The Poly1305 tag length appended to each segment.
tagLen :: Int
tagLen = A.tagSize

-- The variant's byte encoding in the header (cross-port index).
variantByte :: A.Variant -> Word8
variantByte A.ChaCha8Poly1305   = 0
variantByte A.ChaCha12Poly1305  = 1
variantByte A.ChaCha20Poly1305  = 2
variantByte A.XChaCha20Poly1305 = 3

-- Decode the header's variant byte; Nothing for an unknown value.
variantFromByte :: Word8 -> Maybe A.Variant
variantFromByte 0 = Just A.ChaCha8Poly1305
variantFromByte 1 = Just A.ChaCha12Poly1305
variantFromByte 2 = Just A.ChaCha20Poly1305
variantFromByte 3 = Just A.XChaCha20Poly1305
variantFromByte _ = Nothing

-- 32-bit big-endian encode.
u32be :: Word32 -> B.ByteString
u32be w = B.pack
  [ fromIntegral (w `shiftR` 24) .&. 0xff
  , fromIntegral (w `shiftR` 16) .&. 0xff
  , fromIntegral (w `shiftR` 8)  .&. 0xff
  , fromIntegral w               .&. 0xff
  ]

-- 32-bit big-endian decode from four bytes.
u32beAt :: B.ByteString -> Int -> Word32
u32beAt bs i =
  (fromIntegral (B.index bs i)       * 0x1000000)
    + (fromIntegral (B.index bs (i + 1)) * 0x10000)
    + (fromIntegral (B.index bs (i + 2)) * 0x100)
    +  fromIntegral (B.index bs (i + 3))

-- | Encode the FXS1 header for @variant@ and 'chunkSize'.
encodeHeader :: A.Variant -> B.ByteString
encodeHeader variant =
  B.concat [magic, B.singleton (variantByte variant), u32be (fromIntegral chunkSize)]

-- | A parsed FXS1 header.
data Header = Header
  { hVariant   :: A.Variant -- ^ the AEAD variant the file was sealed with
  , hChunkSize :: Int       -- ^ plaintext bytes per full chunk, read from the file
  } deriving (Eq, Show)

-- | Decode and validate a 9-byte FXS1 header: check the magic, read the variant
-- and chunk size. Returns a @Left@ malformed-stream error on a bad magic,
-- unknown variant, short input, or a zero chunk size.
decodeHeader :: B.ByteString -> Either String Header
decodeHeader bytes
  | B.length bytes < headerLen        = Left malformed
  | B.take 4 bytes /= magic           = Left malformed
  | otherwise =
      case variantFromByte (B.index bytes 4) of
        Nothing -> Left malformed
        Just v  ->
          let cs = u32beAt bytes 5
          in if cs == 0
               then Left malformed
               else Right (Header v (fromIntegral cs))

malformed :: String
malformed = "malformed FXS1 stream"

-- | Derive the per-file subkey: @subkey = hchacha20(key, H)@, where @H@ is
-- @nonce[0..16]@ for XChaCha20 and @nonce[0..12] || 0x00000000@ otherwise.
-- Errors if the nonce length is wrong for the variant.
deriveSubkey :: A.Variant -> B.ByteString -> B.ByteString -> Either String B.ByteString
deriveSubkey variant key nonce
  | B.length nonce /= A.nonceSize variant = Left "incorrect nonce length for variant"
  | otherwise =
      let hbytes = case variant of
            A.XChaCha20Poly1305 -> B.take 16 nonce
            _                   -> B.take 12 nonce `B.append` B.replicate 4 0
      in Right (C.hchacha20 key hbytes)

-- | The per-chunk primitive variant: XChaCha20 maps to ChaCha20 (its extended
-- nonce is already folded into the subkey), every other variant is unchanged.
chunkVariant :: A.Variant -> A.Variant
chunkVariant A.XChaCha20Poly1305 = A.ChaCha20Poly1305
chunkVariant other               = other

-- | The 12-byte per-chunk nonce: @counter (11 bytes BE) || lastFlag (1 byte)@.
-- The counter (a 'Word64') is right-aligned in the 11-byte field; the top three
-- bytes stay zero.
chunkNonce :: Word64 -> Bool -> B.ByteString
chunkNonce counter isLast =
  B.pack (counterBytes ++ [flag])
  where
    -- 11 big-endian bytes: three high zero bytes, then the 8-byte counter.
    counterBytes =
      [ 0, 0, 0 ]
        ++ [ fromIntegral (counter `shiftR` s) .&. 0xff | s <- [56, 48 .. 0] ]
    flag = if isLast then 0x01 else 0x00

-- The AAD for a chunk: @header || userAad@ for counter 0, empty otherwise.
aadFor :: B.ByteString -> B.ByteString -> Word64 -> B.ByteString
aadFor header userAad 0 = header `B.append` userAad
aadFor _      _        _ = B.empty

-- | Seal one chunk of @plaintext@ at @counter@ and return the on-disk segment
-- @ct || tag@. @header@ and @userAad@ are needed for the counter-0 AAD; pass the
-- same @header@ used in the file. Errors only on an internal bad nonce/variant.
sealChunk :: A.Variant -> B.ByteString -> B.ByteString -> B.ByteString
          -> Word64 -> Bool -> B.ByteString -> Either String B.ByteString
sealChunk variant subkey header userAad counter isLast plaintext =
  let nonce = chunkNonce counter isLast
      aad   = aadFor header userAad counter
  in case A.seal (chunkVariant variant) subkey nonce aad plaintext of
       Left e        -> Left e
       Right (ct, t) -> Right (ct `B.append` t)

-- | Verify and decrypt one on-disk segment (@ct || tag@) at @counter@. @isLast@
-- marks the final segment, determined by the caller via I/O look-ahead. On a bad
-- tag the segment is rejected with an auth error; a segment shorter than the
-- 16-byte tag is a malformed-stream error.
openChunk :: A.Variant -> B.ByteString -> B.ByteString -> B.ByteString
          -> Word64 -> Bool -> B.ByteString -> Either String B.ByteString
openChunk variant subkey header userAad counter isLast segment
  | B.length segment < tagLen = Left malformed
  | otherwise =
      let (ct, t) = B.splitAt (B.length segment - tagLen) segment
          nonce   = chunkNonce counter isLast
          aad     = aadFor header userAad counter
      in A.open (chunkVariant variant) subkey nonce aad ct t

-- | Stream-encrypt the bytes from @input@ to @output@ in constant memory:
-- write the header, then read 'chunkSize' blocks and seal each as a non-last
-- segment, holding back the trailing bytes so the final read seals the last
-- segment. Always writes exactly one final segment, even for empty input.
-- Errors (wrong nonce length) are returned without consuming input.
streamEncrypt :: A.Variant -> B.ByteString -> B.ByteString -> B.ByteString
              -> Handle -> Handle -> IO (Either String ())
streamEncrypt variant key nonce aad input output =
  case deriveSubkey variant key nonce of
    Left e       -> pure (Left e)
    Right subkey -> do
      let header = encodeHeader variant
      B.hPut output header
      -- Read one chunk ahead: only after seeing whether more input follows do
      -- we know if the chunk just read is the last.
      first <- B.hGet input chunkSize
      loop subkey header 0 first
  where
    loop subkey header !counter cur =
      -- A read shorter than chunkSize means EOF: cur is the last chunk. A
      -- full-size read needs a look-ahead to decide.
      if B.length cur < chunkSize
        then emit subkey header counter cur True >> pure (Right ())
        else do
          nxt <- B.hGet input chunkSize
          if B.null nxt
            then emit subkey header counter cur True >> pure (Right ())
            else do
              emit subkey header counter cur False
              loop subkey header (counter + 1) nxt
    emit subkey header counter dat isLast =
      case sealChunk variant subkey header aad counter isLast dat of
        Left e  -> ioError (userError e) -- unreachable: subkey/nonce always valid
        Right s -> B.hPut output s

-- | Stream-decrypt an FXS1 file from @input@ to @output@ in constant memory:
-- read the 9-byte header (validated, and if @mVariant@ is given it must match),
-- derive the subkey, then read @(chunkSize + 16)@-byte segments with one-segment
-- look-ahead to mark the last. Each segment is verified before its plaintext is
-- written. On any auth or malformed-stream failure, returns @Left@ having
-- written only previously verified chunks.
streamDecrypt :: Maybe A.Variant -> B.ByteString -> B.ByteString -> B.ByteString
              -> Handle -> Handle -> IO (Either String ())
streamDecrypt mVariant key nonce aad input output = do
  header <- B.hGet input headerLen
  case decodeHeader header of
    Left e -> pure (Left e)
    Right (Header variant cs) ->
      case mVariant of
        Just v | v /= variant -> pure (Left malformed)
        _ ->
          case deriveSubkey variant key nonce of
            Left e       -> pure (Left e)
            Right subkey -> do
              let segLen = cs + tagLen
              -- One-segment look-ahead: a segment is the last iff no bytes follow.
              first <- B.hGet input segLen
              loop variant subkey header segLen 0 first
  where
    loop variant subkey header segLen !counter cur = do
      nxt <- B.hGet input segLen
      let isLast = B.null nxt
      case openChunk variant subkey header aad counter isLast cur of
        Left e   -> pure (Left e)
        Right pt -> do
          B.hPut output pt
          if isLast
            then pure (Right ())
            else loop variant subkey header segLen (counter + 1) nxt
