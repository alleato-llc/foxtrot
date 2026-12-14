{-# LANGUAGE BangPatterns #-}

-- | The foxtrot test suite: a small assert-based runner (no test framework
-- dependency) covering all required cases plus the cross-port CLI fixtures.
-- Exits non-zero on any failure.
module Main (main) where

import           Control.Monad          (forM_, when)
import           Data.Bits              (shiftL, shiftR, xor, (.&.), (.|.))
import qualified Data.ByteString        as B
import qualified Data.ByteString.Char8  as BC
import           Data.IORef
import           Data.List              (nub)
import           Data.Word              (Word8)
import           System.Exit            (exitFailure)

import qualified Foxtrot.ChaCha         as C
import qualified Foxtrot.ChaChaPoly1305 as A
import qualified Foxtrot.Poly1305       as P
import qualified Foxtrot.SecretStream   as SS
import qualified Foxtrot.Stream         as S

main :: IO ()
main = do
  fails <- newIORef (0 :: Int)
  total <- newIORef (0 :: Int)
  let check name cond = do
        modifyIORef' total (+ 1)
        if cond
          then putStrLn ("ok   - " ++ name)
          else do
            modifyIORef' fails (+ 1)
            putStrLn ("FAIL - " ++ name)
  runTests check
  nFail <- readIORef fails
  nTot <- readIORef total
  putStrLn ("\n" ++ show (nTot - nFail) ++ "/" ++ show nTot ++ " passed")
  when (nFail > 0) exitFailure

type Check = String -> Bool -> IO ()

runTests :: Check -> IO ()
runTests check = do
  -- 1. ChaCha20 block, RFC 8439 section 2.3.2.
  let k = h "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
      n1 = h "000000090000004a00000000"
      blkWant = h ("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                ++ "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")
  check "1. ChaCha20 block RFC 8439 2.3.2" (C.block k 1 n1 C.Rounds20 == blkWant)

  -- 2. ChaCha20 encryption, RFC 8439 2.4.2, plus decrypt round-trip.
  let n2 = h "000000000000004a00000000"
      pt2 = BC.pack ("Ladies and Gentlemen of the class of '99: "
                  ++ "If I could offer you only one tip for the future, sunscreen would be it.")
      encWant = h ("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
                ++ "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
                ++ "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
                ++ "5af90bbf74a35be6b40b8eedf2785e42874d")
      enc2 = C.apply k 1 n2 C.Rounds20 pt2
  check "2a. ChaCha20 encrypt RFC 8439 2.4.2" (enc2 == encWant)
  check "2b. ChaCha20 decrypt round-trip" (C.apply k 1 n2 C.Rounds20 enc2 == pt2)

  -- 3. HChaCha20 subkey, draft-irtf-cfrg-xchacha-03 2.2.1.
  let hn = h "000000090000004a0000000031415927"
      hWant = h "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
  check "3. HChaCha20 subkey draft 2.2.1" (C.hchacha20 k hn == hWant)

  -- 4. ChaCha8 / ChaCha12 block known-answer + round-trip + distinctness.
  let want8 = h ("eead9dfbbc60443e9d6811bab8e60a3ac6001e0dfb985f65efcb0ea42454411c"
              ++ "64747ef73d4766e0c20e19208e5cb11777d487263152e65dc5ff947fcab23b2b")
      want12 = h ("7f8b136677c73799e3e7777d16e6d8ccc787ce39694990c628e087029ce9190b"
               ++ "da4be31ac3fe2102a9ad737cf82fa3b06e68b63371c65c827299040ade1ba8a0")
  check "4a. ChaCha8 block KAT" (C.block k 1 n1 C.Rounds8 == want8)
  check "4b. ChaCha12 block KAT" (C.block k 1 n1 C.Rounds12 == want12)
  let rkey = B.replicate 32 0x11
      rnon = B.replicate 12 0x22
      orig = B.pack (map fromIntegral [0 .. 199 :: Int])
      rtOk r = let c = C.apply rkey 1 rnon r orig
               in c /= orig && C.apply rkey 1 rnon r c == orig
  check "4c. reduced-round round-trips" (all rtOk [C.Rounds8, C.Rounds12, C.Rounds20])
  let ks8 = C.block rkey 0 rnon C.Rounds8
      ks12 = C.block rkey 0 rnon C.Rounds12
      ks20 = C.block rkey 0 rnon C.Rounds20
  check "4d. rounds 8/12/20 distinct" (length (nub [ks8, ks12, ks20]) == 3)

  -- 5. Poly1305 tag, RFC 8439 2.5.2.
  let pk = h "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"
      pmsg = BC.pack "Cryptographic Forum Research Group"
      pWant = h "a8061dc1305136c6c22b8baf0c0127a9"
  check "5. Poly1305 tag RFC 8439 2.5.2" (P.mac pk pmsg == pWant)

  -- 6. Poly1305 incremental == one-shot across chunk sizes.
  let pk6 = B.replicate 32 0x24
      pmsg6 = B.pack (map fromIntegral [0 .. 199 :: Int])
      oneShot = P.mac pk6 pmsg6
      incr step =
        let chunks = chunkBy step pmsg6
            st = foldl P.update (P.new pk6) chunks
        in P.finalize st
  check "6. Poly1305 incremental == one-shot" (all (\s -> incr s == oneShot) [1, 3, 7, 16, 31, 64])

  -- 7. ChaCha20-Poly1305 AEAD, RFC 8439 2.8.2.
  let ak = h "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
      an = h "070000004041424344454647"
      aad = h "50515253c0c1c2c3c4c5c6c7"
      apt = BC.pack ("Ladies and Gentlemen of the class of '99: "
                  ++ "If I could offer you only one tip for the future, sunscreen would be it.")
      aCtWant = h ("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                ++ "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                ++ "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                ++ "3ff4def08e4b7a9de576d26586cec64b6116")
      aTagWant = h "1ae10b594f09e26a7e902ecbd0600691"
  case A.seal A.ChaCha20Poly1305 ak an aad apt of
    Left e -> check ("7. AEAD seal: " ++ e) False
    Right (ct, tag) -> do
      check "7a. ChaCha20-Poly1305 ciphertext RFC 8439 2.8.2" (ct == aCtWant)
      check "7b. ChaCha20-Poly1305 tag RFC 8439 2.8.2" (tag == aTagWant)
      check "7c. ChaCha20-Poly1305 open round-trip"
        (A.open A.ChaCha20Poly1305 ak an aad ct tag == Right apt)

  -- 8. XChaCha20-Poly1305 AEAD draft vector + round-trip.
  let xn = h "404142434445464748494a4b4c4d4e4f5051525354555657"
      xCtWant = h ("bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
                ++ "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
                ++ "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
                ++ "21f9664c97637da9768812f615c68b13b52e")
      xTagWant = h "c0875924c1c7987947deafd8780acf49"
  case A.seal A.XChaCha20Poly1305 ak xn aad apt of
    Left e -> check ("8. XChaCha20 seal: " ++ e) False
    Right (ct, tag) -> do
      check "8a. XChaCha20-Poly1305 ciphertext draft" (ct == xCtWant)
      check "8b. XChaCha20-Poly1305 tag draft" (tag == xTagWant)
      check "8c. XChaCha20-Poly1305 open round-trip"
        (A.open A.XChaCha20Poly1305 ak xn aad ct tag == Right apt)

  -- 9. ChaCha8/12-Poly1305 AEAD known-answer (from the Go/TS test).
  let kat8Ct = h ("92a6d1239f63d2f562bd5901d90df4fc53f63a1ec5201aa80648198a6436f717"
               ++ "26d646a496ea4c0dfa2ccfc994770e46e304829d1ad76490db4c27235cc6ebbf"
               ++ "25003fd30da6c4b76b7a90a947226c0122e9092fc556115ff72eac3f4970c239"
               ++ "bceeb55d3f61d8520c109131d5a7a1510864")
      kat8Tag = h "cae943b1d1d6ecfd13efbe36c2e356e0"
      kat12Ct = h ("bbc935da158bf5a6b9df5259d03ff5fe6d812e72ad173a9649f4d4f3fe0c6fe9"
                ++ "eb888ab6c2653641cb86516f30c5a51297625bd55c8e830d92b6a01ce8856ccb"
                ++ "29206e79696ec74b132769ed276b721aaa6386864e7fc192ee2d681e364786a6"
                ++ "db7c1d691ab8b0382b60a2378bd7d4d631d8")
      kat12Tag = h "ba2ded46daca2bd2bbdb67e4a3363e87"
  check "9a. ChaCha8-Poly1305 KAT"
    (A.seal A.ChaCha8Poly1305 ak an aad apt == Right (kat8Ct, kat8Tag))
  check "9b. ChaCha12-Poly1305 KAT"
    (A.seal A.ChaCha12Poly1305 ak an aad apt == Right (kat12Ct, kat12Tag))

  -- 10. Every variant: round-trips, rejects flipped ct byte, rejects wrong AAD.
  let allVars = [A.ChaCha8Poly1305, A.ChaCha12Poly1305, A.ChaCha20Poly1305, A.XChaCha20Poly1305]
      vk = B.replicate 32 0x33
      vaad = BC.pack "associated"
      vpt = BC.pack "every variant must round-trip and reject tampering"
  forM_ allVars $ \v -> do
    let vn = B.replicate (A.nonceSize v) 0x44
    case A.seal v vk vn vaad vpt of
      Left e -> check ("10. seal " ++ show v ++ ": " ++ e) False
      Right (ct, tag) -> do
        check ("10a. " ++ show v ++ " ct /= pt") (ct /= vpt)
        check ("10b. " ++ show v ++ " round-trip") (A.open v vk vn vaad ct tag == Right vpt)
        let bad = flipByte0 ct
        check ("10c. " ++ show v ++ " rejects flipped ct") (isLeft (A.open v vk vn vaad bad tag))
        check ("10d. " ++ show v ++ " rejects wrong AAD")
          (isLeft (A.open v vk vn (BC.pack "other") ct tag))

  -- 11. Wrong nonce length rejected.
  check "11a. chacha20 with 24-byte nonce rejected"
    (isLeft (A.seal A.ChaCha20Poly1305 vk (B.replicate 24 0) B.empty (BC.pack "x")))
  check "11b. xchacha20 with 12-byte nonce rejected"
    (isLeft (A.seal A.XChaCha20Poly1305 vk (B.replicate 12 0) B.empty (BC.pack "x")))

  -- 12. Empty plaintext with empty AAD round-trips for every variant.
  let ek = B.replicate 32 0x77
  forM_ allVars $ \v -> do
    let en = B.replicate (A.nonceSize v) 0x88
    case A.seal v ek en B.empty B.empty of
      Left e -> check ("12. empty seal " ++ show v ++ ": " ++ e) False
      Right (ct, tag) -> do
        check ("12a. " ++ show v ++ " empty ct") (B.null ct)
        check ("12b. " ++ show v ++ " empty round-trip") (A.open v ek en B.empty ct tag == Right B.empty)
        check ("12c. " ++ show v ++ " empty rejects flipped tag")
          (isLeft (A.open v ek en B.empty ct (flipByte0 tag)))

  -- 13. This port exposes only the allocating AEAD form (seal/open return new
  -- ByteStrings; there is no separate in-place API), so 13 is not applicable.
  -- We assert seal is deterministic instead (same inputs -> same output).
  check "13. seal is deterministic"
    (A.seal A.ChaCha20Poly1305 ak an aad apt == A.seal A.ChaCha20Poly1305 ak an aad apt)

  -- 13b-e. Message length limit: 2^32 - 1 blocks of 64 bytes from block 1; one
  -- more would wrap the counter. Checked on the helper, so no 256 GiB buffer.
  check "13b. maxMessageLen == (2^32 - 1) * 64"
    (A.maxMessageLen == (2 ^ (32 :: Int) - 1) * 64)
  check "13c. empty message accepted" (A.checkLen 0 == Right ())
  check "13d. maxMessageLen accepted" (A.checkLen A.maxMessageLen == Right ())
  check "13e. maxMessageLen + 1 rejected"
    (A.checkLen (A.maxMessageLen + 1) == Left A.messageTooLong)

  -- 14. FXS1 streaming (pure chunk helpers, mirroring the IO driver's framing).
  let sk = h "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
      sAad = h "f0f1f2f3"
      sNonce v = B.replicate (A.nonceSize v) 0
      sVars = [A.ChaCha8Poly1305, A.ChaCha12Poly1305, A.ChaCha20Poly1305, A.XChaCha20Poly1305]
      cs = S.chunkSize
      -- Header validation.
      hdrOk v = S.decodeHeader (S.encodeHeader v) == Right (S.Header v cs)
  check "14a. FXS1 header round-trips for all variants" (all hdrOk sVars)
  check "14b. FXS1 header rejects bad magic"
    (isLeft (S.decodeHeader (h "5858585802000100" `B.append` B.singleton 0)))
  check "14c. FXS1 header rejects unknown variant"
    (isLeft (S.decodeHeader (S.magic `B.append` h "ff00010000")))
  check "14d. FXS1 header rejects short input"
    (isLeft (S.decodeHeader (S.magic `B.append` h "02")))

  -- 14e. Round-trips across the chunk boundary, for every variant.
  let sizes = [cs - 1, cs, cs + 1, 2 * cs, 3 * cs + 123, 0]
      sPt n = B.pack [ fromIntegral (i `mod` 251) | i <- [0 .. n - 1] ]
  forM_ sVars $ \v ->
    forM_ sizes $ \n -> do
      let pt = sPt n
          file = streamEncryptPure v sk (sNonce v) sAad pt
      check ("14e. " ++ show v ++ " stream round-trip size " ++ show n)
        (streamDecryptPure v sk (sNonce v) sAad file == Right pt)

  -- 14f. Empty plaintext is exactly one empty final segment (header + tag).
  let emptyFile = streamEncryptPure A.ChaCha20Poly1305 sk (sNonce A.ChaCha20Poly1305) sAad B.empty
  check "14f. FXS1 empty == header + one empty final segment"
    (B.length emptyFile == S.headerLen + S.tagLen)

  -- 14g. Exact multiple of chunkSize: no extra empty trailing segment.
  let exactPt = sPt (2 * cs)
      exactFile = streamEncryptPure A.ChaCha20Poly1305 sk (sNonce A.ChaCha20Poly1305) sAad exactPt
  check "14g. FXS1 exact-multiple has exactly two segments"
    (B.length exactFile == S.headerLen + 2 * (cs + S.tagLen))
  check "14g. FXS1 exact-multiple round-trips"
    (streamDecryptPure A.ChaCha20Poly1305 sk (sNonce A.ChaCha20Poly1305) sAad exactFile == Right exactPt)

  -- 14h. Truncation detected: dropping the final segment fails decrypt.
  let truncPt = sPt (2 * cs + 7)
      truncFile = streamEncryptPure A.ChaCha20Poly1305 sk (sNonce A.ChaCha20Poly1305) sAad truncPt
      truncated = B.take (S.headerLen + 2 * (cs + S.tagLen)) truncFile
  check "14h. FXS1 truncation (dropped final segment) detected"
    (isLeft (streamDecryptPure A.ChaCha20Poly1305 sk (sNonce A.ChaCha20Poly1305) sAad truncated))
  check "14h. FXS1 chopped trailing byte detected"
    (isLeft (streamDecryptPure A.ChaCha20Poly1305 sk (sNonce A.ChaCha20Poly1305) sAad
              (B.take (B.length truncFile - 1) truncFile)))

  -- 14i. Tamper detected: flipping a byte anywhere fails decrypt.
  let tamPt = sPt (cs + 50)
      tamFile = streamEncryptPure A.ChaCha20Poly1305 sk (sNonce A.ChaCha20Poly1305) sAad tamPt
      flipAt i bs = let (a, b) = B.splitAt i bs
                    in a `B.append` B.cons (B.head b `xor` 1) (B.tail b)
      tamDec f = streamDecryptPure A.ChaCha20Poly1305 sk (sNonce A.ChaCha20Poly1305) sAad f
  check "14i. FXS1 tamper in first ciphertext detected" (isLeft (tamDec (flipAt (S.headerLen + 5) tamFile)))
  check "14i. FXS1 tamper in header (variant byte) detected" (isLeft (tamDec (flipAt 4 tamFile)))
  check "14i. FXS1 tamper in final tag detected" (isLeft (tamDec (flipAt (B.length tamFile - 1) tamFile)))

  -- 14j. FXS1 single-chunk known-answer (the cross-port fixtures).
  let sfpt = h "666f7874726f742063726f73732d706f727420766563746f72"
      sfix v want = check ("14j. FXS1 fixture " ++ show v)
        (toHex (streamEncryptPure v sk (sNonce v) sAad sfpt) == want)
  sfix A.ChaCha8Poly1305
    "465853310000010000a5a89a9115e9639dbb0ffb96a63ed5bf865079f10e76af7371c7a52442ca2363433ed3266a62442abe"
  sfix A.ChaCha12Poly1305
    "465853310100010000cf97beb03cdd2958c7c4243c46b4e5f7b3215295d4cb47ab02503996c3e65de25b01235bffd5631050"
  sfix A.ChaCha20Poly1305
    "465853310200010000231ba5c592d842d21d45a820475335c03b02e2026e86df4f620be7bd1d260fd70b991543b30845c5f3"
  sfix A.XChaCha20Poly1305
    "465853310300010000231ba5c592d842d21d45a820475335c03b02e2026e86df4f6299cd618d08c1ff5a10f88a24e7947cdb"

  -- Cross-port CLI fixtures: encrypt output (ciphertext||tag).
  let fk = h "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
      f12n = h "000000000000000000000000"
      f24n = h "000000000000000000000000000000000000000000000000"
      faad = h "f0f1f2f3"
      fpt = h "666f7874726f742063726f73732d706f727420766563746f72"
      fixture v fn want = case A.seal v fk fn faad fpt of
        Left e -> check ("fixture " ++ show v ++ ": " ++ e) False
        Right (ct, tag) -> check ("fixture " ++ show v) (toHex (ct `B.append` tag) == want)
  fixture A.ChaCha8Poly1305 f12n
    "1075167bbaddcc7996db9cdd642705f6c2c403b81cb411f440954f321ee0bb5a7eedb07a1390c02235"
  fixture A.ChaCha12Poly1305 f12n
    "0a95e2d4f15406c0b82e7a214efcf32947fa2c9d4b7810277613138eaeadec62ce2f5adf369daf62e1"
  fixture A.ChaCha20Poly1305 f12n
    "7ed73a45df89d2f170133312dc6e3e488ac5d38384ce2f339e7701cc452b218529c101ffda6136f1c7"
  fixture A.XChaCha20Poly1305 f24n
    "f369f4b39ee7913975fc104a9f3b4e854ec88de51ff33964b9db8440ad6e248b8d2494d24cae73be46"

  -- signet tag fixture.
  check "signet tag fixture" (toHex (P.mac fk fpt) == "83cd6bfd223adbc282d0066c8cc53223")

  -- 15. libsodium secretstream decrypt interop. The fixtures live in
  -- tests/secretstream/, read at runtime relative to the cabal test working
  -- directory (haskell/). The shared key is 00 01 .. 1f.
  let ssKey = h "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
      ssDir = "../tests/secretstream/"
  -- 15a-d. Decrypt each fixture: plaintext matches and the tag sequence is as
  -- documented (the last is FINAL).
  let ssCheck name chunk wantTags = do
        ss <- B.readFile (ssDir ++ name ++ ".ss")
        pt <- B.readFile (ssDir ++ name ++ ".pt")
        case decryptSecretStream ssKey chunk ss of
          Left e -> check ("15. " ++ name ++ ": " ++ e) False
          Right (gotPt, gotTags) -> do
            check ("15. " ++ name ++ " plaintext") (gotPt == pt)
            check ("15. " ++ name ++ " tags") (gotTags == wantTags)
  ssCheck "single" 4096 [SS.tagFinal]
  ssCheck "multi"  64   [SS.tagMessage, SS.tagMessage, SS.tagMessage, SS.tagFinal]
  ssCheck "rekey"  64   [SS.tagMessage, SS.tagRekey, SS.tagMessage, SS.tagFinal]
  ssCheck "empty"  4096 [SS.tagFinal]

  -- 15e. A flipped byte in a message fails authentication.
  multiSs <- B.readFile (ssDir ++ "multi.ss")
  let tamperedSs = flipAt (24 + 5) multiSs -- a byte past the 24-byte header
  check "15e. secretstream tampered byte rejected"
    (isLeft (decryptSecretStream ssKey 64 tamperedSs))

  -- 15f. A wrong chunk size misaligns the first message and fails loudly.
  check "15f. secretstream wrong chunk size rejected"
    (isLeft (decryptSecretStream ssKey 128 multiSs))

  -- 15g. A short/bad header is a malformed-stream error (initPull rejects it).
  check "15g. secretstream short header rejected"
    (isLeft (SS.initPull ssKey (B.take 10 multiSs)))

  -- 15h. EOF before a FINAL message is a truncated stream (drop the last
  -- message of the 4-message multi fixture).
  let truncSs = B.take (24 + 3 * (64 + SS.aLen)) multiSs
  check "15h. secretstream truncated stream rejected"
    (isLeft (decryptSecretStream ssKey 64 truncSs))

isLeft :: Either a b -> Bool
isLeft (Left _) = True
isLeft _        = False

-- Pure FXS1 encrypt over the chunk helpers, framing exactly as the IO driver:
-- header, then chunkSize-byte chunks holding back the trailing bytes so the
-- last chunk (0..chunkSize) carries lastFlag=1. Always one final segment.
streamEncryptPure :: A.Variant -> B.ByteString -> B.ByteString -> B.ByteString
                  -> B.ByteString -> B.ByteString
streamEncryptPure variant key nonce aad plaintext =
  case S.deriveSubkey variant key nonce of
    Left e       -> error ("deriveSubkey: " ++ e)
    Right subkey ->
      let header = S.encodeHeader variant
          cs     = S.chunkSize
          go !counter cur =
            if B.length cur <= cs
              then [seal1 subkey header counter True cur]
              else let (full, rest) = B.splitAt cs cur
                   in seal1 subkey header counter False full : go (counter + 1) rest
      in B.concat (header : go 0 plaintext)
  where
    seal1 subkey header counter isLast dat =
      case S.sealChunk variant subkey header aad counter isLast dat of
        Left e  -> error ("sealChunk: " ++ e)
        Right s -> s

-- Pure FXS1 decrypt over the chunk helpers, with the same one-segment look-ahead
-- the IO driver uses: a segment is last iff no more bytes follow it.
streamDecryptPure :: A.Variant -> B.ByteString -> B.ByteString -> B.ByteString
                  -> B.ByteString -> Either String B.ByteString
streamDecryptPure variant key nonce aad file =
  let (header, body) = B.splitAt S.headerLen file
  in case S.decodeHeader header of
       Left e -> Left e
       Right (S.Header hv cs) ->
         if hv /= variant
           then Left "variant mismatch"
           else case S.deriveSubkey variant key nonce of
                  Left e       -> Left e
                  Right subkey -> go subkey header (cs + S.tagLen) 0 body []
  where
    go subkey header segLen !counter remaining acc =
      let (segment, rest) = B.splitAt segLen remaining
          isLast = B.null rest
      in case S.openChunk variant subkey header aad counter isLast segment of
           Left e   -> Left e
           Right pt ->
             if isLast
               then Right (B.concat (reverse (pt : acc)))
               else go subkey header segLen (counter + 1) rest (pt : acc)

-- Decrypt a whole fixed-chunk secretstream file (the test driver, mirroring the
-- CLI): read the 24-byte header, init the puller, then read chunk+aLen byte
-- messages, threading the state, until the FINAL tag. An empty read before
-- FINAL is a truncated stream.
decryptSecretStream :: B.ByteString -> Int -> B.ByteString
                    -> Either String (B.ByteString, [Word8])
decryptSecretStream key chunk file =
  let (header, body) = B.splitAt SS.headerLen file
  in if B.length header < SS.headerLen
       then Left "short header"
       else do
         st <- SS.initPull key header
         go st (chunk + SS.aLen) body [] []
  where
    go st segLen remaining accPt accTags
      | B.null remaining = Left "truncated (no final message)"
      | otherwise =
          let (msg, rest) = B.splitAt segLen remaining
          in do
            (pt, tag, st') <- SS.pull st msg B.empty
            let accPt'   = pt : accPt
                accTags' = tag : accTags
            if tag == SS.tagFinal
              then Right (B.concat (reverse accPt'), reverse accTags')
              else go st' segLen rest accPt' accTags'

-- Flip the low bit of the byte at index i (for tamper tests).
flipAt :: Int -> B.ByteString -> B.ByteString
flipAt i bs =
  let (a, b) = B.splitAt i bs
  in case B.uncons b of
       Nothing       -> bs
       Just (x, rest) -> a `B.append` B.cons (x `xor` 1) rest

flipByte0 :: B.ByteString -> B.ByteString
flipByte0 bs
  | B.null bs = bs
  | otherwise = B.cons (B.head bs `xor` 1) (B.tail bs)

chunkBy :: Int -> B.ByteString -> [B.ByteString]
chunkBy step bs
  | B.null bs = []
  | otherwise = let (a, b) = B.splitAt step bs in a : chunkBy step b

-- Hex decode (test vectors only; well-formed input).
h :: String -> B.ByteString
h = B.pack . go
  where
    go [] = []
    go (a : b : rest) = (nib a `shiftL` 4 .|. nib b) : go rest
    go _ = error "odd hex"
    nib c
      | c >= '0' && c <= '9' = fromIntegral (fromEnum c - fromEnum '0')
      | c >= 'a' && c <= 'f' = fromIntegral (fromEnum c - fromEnum 'a' + 10)
      | otherwise = error ("bad hex char " ++ [c])

toHex :: B.ByteString -> String
toHex = concatMap byteHex . B.unpack
  where
    byteHex w = [ digit (w `shiftR` 4), digit (w .&. 0x0f) ]
    digit n | n < 10    = toEnum (fromEnum '0' + fromIntegral n)
            | otherwise = toEnum (fromEnum 'a' + fromIntegral n - 10)
