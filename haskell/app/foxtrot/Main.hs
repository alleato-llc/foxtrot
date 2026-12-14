-- | The foxtrot CLI: ChaCha-Poly1305 authenticated encryption over files or
-- stdio, in the FXS1 chunked streaming format. It supports the
-- ChaCha8/12/20-Poly1305 and XChaCha20-Poly1305 variants via --variant, using
-- only base + bytestring plus the foxtrot library.
--
-- The on-disk layout is FXS1 (see "Foxtrot.Stream"): a 9-byte header followed by
-- one or more authenticated segments. encrypt and decrypt both stream in
-- constant memory and work on pipes. The other foxtrot ports use the identical
-- format, so their outputs decrypt across all ports.
module Main (main) where

import           Control.Exception    (SomeException, try)
import           Control.Monad        (when)
import           Data.Bits            (shiftL, (.|.))
import qualified Data.ByteString      as B
import           Data.Char            (toLower)
import           Data.Word            (Word8)
import           System.Directory     (removeFile)
import           System.Environment   (getArgs)
import           System.Exit          (exitFailure)
import           System.IO            (Handle, hPutStrLn, stderr, stdin, stdout)
import qualified System.IO            as IO

import qualified Foxtrot.ChaChaPoly1305 as A
import qualified Foxtrot.SecretStream   as SS
import qualified Foxtrot.Stream         as S

version :: String
version = "0.1.0"

usage :: String
usage = unlines
  [ "foxtrot - ChaCha-Poly1305 authenticated encryption (FXS1 streaming format)"
  , ""
  , "An educational implementation that has not been audited: do not use it to"
  , "protect real data."
  , ""
  , "USAGE:"
  , "    foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]"
  , ""
  , "ARGS:"
  , "    encrypt    input is plaintext; output is an FXS1 stream (header + authenticated chunks)"
  , "    decrypt    input is an FXS1 stream; output is the verified plaintext"
  , ""
  , "OPTIONS:"
  , "    --key <hex>       32-byte key, hex-encoded (64 hex chars)         [required]"
  , "    --nonce <hex>     nonce, hex-encoded; 12 bytes (24 hex chars), or"
  , "                      24 bytes (48 hex chars) for xchacha20           [required]"
  , "    --variant <name>  chacha8 | chacha12 | chacha20 | xchacha20       [default: chacha20]"
  , "    --aad <hex>       associated data, hex-encoded                    [default: empty]"
  , "    --format <name>   fxs1 (default) | secretstream                   [default: fxs1]"
  , "    --chunk-size <n>  secretstream message size, bytes (decrypt only) [default: 4096]"
  , "    --in <path>       input file                                      [default: stdin]"
  , "    --out <path>      output file                                     [default: stdout]"
  , "    -h, --help        print this help and exit"
  , "    --version         print the version and exit"
  , ""
  , "INTEROP:"
  , "    --format secretstream  decrypt a libsodium crypto_secretstream file (decrypt"
  , "                           only; needs --key and the --chunk-size used to encrypt;"
  , "                           --nonce/--variant/--aad do not apply)."
  , ""
  , "VARIANTS:"
  , "    chacha20    the standard ChaCha20-Poly1305 (RFC 8439)"
  , "    xchacha20   24-byte nonce (safe to pick at random); standard, draft-verified"
  , "    chacha12    reduced-round speed variant; nonstandard, no official vectors"
  , "    chacha8     reduced-round speed variant; nonstandard, no official vectors"
  , ""
  , "FXS1 streams large files in constant memory; each chunk is authenticated"
  , "before its plaintext is released. A key and nonce must never be reused"
  , "together for two different messages."
  ]

main :: IO ()
main = do
  args <- getArgs
  res <- run args
  case res of
    Left err -> hPutStrLn stderr ("foxtrot: " ++ err) >> exitFailure
    Right () -> pure ()

run :: [String] -> IO (Either String ())
run args
  | any (`elem` ["-h", "--help"]) args = putStr usage >> pure (Right ())
  | "--version" `elem` args = putStrLn ("foxtrot " ++ version) >> pure (Right ())
  | null args = pure (Left ("missing command\n\n" ++ usage))
  | otherwise =
      case head args of
        "encrypt" -> dispatch True (tail args)
        "decrypt" -> dispatch False (tail args)
        cmd       -> pure (Left ("unknown command " ++ show cmd ++ "\n\n" ++ usage))

dispatch :: Bool -> [String] -> IO (Either String ())
dispatch encrypting rest =
  case parseOpts rest of
    Left err   -> pure (Left err)
    Right opts -> runOpts encrypting opts

data Opts = Opts
  { oKey     :: String
  , oNonce   :: String
  , oAad     :: String
  , oVariant :: String
  , oFormat  :: String
  , oChunk   :: String
  , oIn      :: Maybe FilePath
  , oOut     :: Maybe FilePath
  }

emptyOpts :: Opts
emptyOpts = Opts "" "" "" "" "" "" Nothing Nothing

parseOpts :: [String] -> Either String Opts
parseOpts = go emptyOpts
  where
    go acc [] = Right acc
    go acc (flag : more) =
      case flag of
        "--key"     -> withVal (\v -> acc { oKey = v })
        "--nonce"   -> withVal (\v -> acc { oNonce = v })
        "--aad"     -> withVal (\v -> acc { oAad = v })
        "--variant" -> withVal (\v -> acc { oVariant = v })
        "--format"  -> withVal (\v -> acc { oFormat = v })
        "--chunk-size" -> withVal (\v -> acc { oChunk = v })
        "--in"      -> withVal (\v -> acc { oIn = Just v })
        "--out"     -> withVal (\v -> acc { oOut = Just v })
        _           -> Left ("unknown option " ++ show flag ++ "\n\n" ++ usage)
      where
        withVal f =
          case more of
            (v : rest') -> go (f v) rest'
            []          -> Left (flag ++ " needs a value")

runOpts :: Bool -> Opts -> IO (Either String ())
runOpts encrypting opts =
  case map toLower (oFormat opts) of
    "" -> runFxs1
    "fxs1" -> runFxs1
    "secretstream" -> runSecretStream encrypting opts
    other -> pure (Left ("unknown --format " ++ show other ++ " (fxs1|secretstream)"))
  where
    runFxs1 = runFxs1Opts encrypting opts

-- The libsodium secretstream interop path: decrypt only, key + chunk size, no
-- nonce/variant/aad. See "Foxtrot.SecretStream".
runSecretStream :: Bool -> Opts -> IO (Either String ())
runSecretStream encrypting opts
  | encrypting =
      pure (Left "--format secretstream is decrypt-only (foxtrot does not produce secretstream files)")
  | otherwise =
      case prepare of
        Left err -> pure (Left err)
        Right (key, chunk) -> do
          inH <- openInput (oIn opts)
          outH <- openOutput (oOut opts)
          result <- decryptSecretStream key chunk inH outH
          closeInput (oIn opts) inH
          closeOutput (oOut opts) outH
          case result of
            Left err -> cleanupOut (oOut opts) >> pure (Left err)
            Right () -> pure (Right ())
  where
    prepare = do
      when (null (oKey opts)) (Left "--key is required")
      key <- mapErr "key" (unhex (oKey opts))
      when (B.length key /= 32) (Left ("key must be 32 bytes, got " ++ show (B.length key)))
      chunk <- parseChunk (oChunk opts)
      Right (key, chunk)

    parseChunk "" = Right 4096
    parseChunk s = case reads s :: [(Int, String)] of
      [(n, "")] | n > 0 -> Right n
      _ -> Left "--chunk-size must be a positive integer"

-- Read the 24-byte header, init the puller, then loop reading fixed
-- (chunk + aLen)-byte messages, verify-and-decrypt each, write the plaintext,
-- and stop at the FINAL tag. A wrong chunk size misaligns the first message and
-- fails authentication (loud, not silent). EOF before a FINAL message is a
-- truncated stream. Auth failure stops before any further write (and the caller
-- deletes the --out file).
decryptSecretStream :: B.ByteString -> Int -> Handle -> Handle -> IO (Either String ())
decryptSecretStream key chunk inH outH = do
  header <- B.hGet inH SS.headerLen
  if B.length header < SS.headerLen
    then pure (Left "input is too short to contain a secretstream header")
    else case SS.initPull key header of
           Left e   -> pure (Left e)
           Right st -> loop st
  where
    segLen = chunk + SS.aLen
    loop st = do
      msg <- B.hGet inH segLen
      if B.null msg
        then pure (Left "secretstream is truncated (no final message)")
        else case SS.pull st msg B.empty of
               Left _ -> pure (Left "authentication failed")
               Right (plaintext, tag, st') -> do
                 B.hPut outH plaintext
                 if tag == SS.tagFinal
                   then pure (Right ())
                   else loop st'

runFxs1Opts :: Bool -> Opts -> IO (Either String ())
runFxs1Opts encrypting opts =
  case prepare of
    Left err -> pure (Left err)
    Right (variant, hadVariant, key, nonce, aad) ->
      if encrypting
        then withIO $ \inH outH ->
               mapAead variant <$> S.streamEncrypt variant key nonce aad inH outH
        else withIO $ \inH outH -> do
               -- Only enforce a variant override on decrypt if --variant was
               -- explicitly given; otherwise read it from the header.
               let mv = if hadVariant then Just variant else Nothing
               r <- S.streamDecrypt mv key nonce aad inH outH
               pure (mapAead variant r)
  where
    prepare = do
      variant <- parseVariant (oVariant opts)
      let hadVariant = not (null (oVariant opts))
      when (null (oKey opts)) (Left "--key is required")
      when (null (oNonce opts)) (Left "--nonce is required")
      key <- mapErr "key" (unhex (oKey opts))
      when (B.length key /= 32) (Left ("key must be 32 bytes, got " ++ show (B.length key)))
      nonce <- mapErr "nonce" (unhex (oNonce opts))
      aad <- if null (oAad opts) then Right B.empty else mapErr "aad" (unhex (oAad opts))
      Right (variant, hadVariant, key, nonce, aad)

    -- Open the input/output handles (file or stdio, binary mode), run the
    -- streaming action, and on failure clean up an --out file so a partial,
    -- unverified output is never left behind.
    withIO act = do
      inH <- openInput (oIn opts)
      outH <- openOutput (oOut opts)
      result <- act inH outH
      closeInput (oIn opts) inH
      closeOutput (oOut opts) outH
      case result of
        Left err -> do
          cleanupOut (oOut opts)
          pure (Left err)
        Right () -> pure (Right ())

-- Map the AEAD / stream error strings to the CLI's user-facing messages.
mapAead :: A.Variant -> Either String () -> Either String ()
mapAead variant = either (Left . tr) Right
  where
    tr err
      | err == "incorrect nonce length for variant" =
          let n = A.nonceSize variant
          in "--nonce must be " ++ show n ++ " bytes (" ++ show (n * 2)
               ++ " hex chars) for this variant"
      | err == "message authentication failed" = "authentication failed"
      | err == A.messageTooLong = "a chunk is too long for one message"
      | otherwise = err

parseVariant :: String -> Either String A.Variant
parseVariant name =
  case map toLower name of
    ""          -> Right A.ChaCha20Poly1305
    "chacha20"  -> Right A.ChaCha20Poly1305
    "chacha8"   -> Right A.ChaCha8Poly1305
    "chacha12"  -> Right A.ChaCha12Poly1305
    "xchacha20" -> Right A.XChaCha20Poly1305
    _           -> Left ("unknown variant " ++ show name ++ " (chacha8|chacha12|chacha20|xchacha20)")

mapErr :: String -> Either String a -> Either String a
mapErr prefix = either (\e -> Left (prefix ++ ": " ++ e)) Right

openInput :: Maybe FilePath -> IO Handle
openInput Nothing     = IO.hSetBinaryMode stdin True >> pure stdin
openInput (Just path) = do
  h <- IO.openBinaryFile path IO.ReadMode
  pure h

closeInput :: Maybe FilePath -> Handle -> IO ()
closeInput Nothing  _ = pure ()
closeInput (Just _) h = IO.hClose h

openOutput :: Maybe FilePath -> IO Handle
openOutput Nothing     = IO.hSetBinaryMode stdout True >> pure stdout
openOutput (Just path) = IO.openBinaryFile path IO.WriteMode

closeOutput :: Maybe FilePath -> Handle -> IO ()
closeOutput Nothing  h = IO.hFlush h
closeOutput (Just _) h = IO.hClose h

-- Delete the --out file after an auth/stream failure so no partial, unverified
-- plaintext (or ciphertext) is left on disk. stdout cannot be unwound.
cleanupOut :: Maybe FilePath -> IO ()
cleanupOut Nothing     = pure ()
cleanupOut (Just path) = do
  _ <- try (removeFile path) :: IO (Either SomeException ())
  pure ()

-- Hex decoding: tolerant of internal whitespace, like the other CLIs' unhex.
unhex :: String -> Either String B.ByteString
unhex s =
  let cleaned = filter (not . isSpace) s
  in if odd (length cleaned)
       then Left "odd-length hex string"
       else fmap B.pack (mapM pair (chunk2 cleaned))
  where
    isSpace c = c == ' ' || c == '\t' || c == '\n' || c == '\r'
    chunk2 [] = []
    chunk2 (a : b : rest) = [a, b] : chunk2 rest
    chunk2 _ = error "unreachable"
    pair [hi, lo] = do
      h <- nibble hi
      l <- nibble lo
      Right (fromIntegral (h `shiftL` 4 .|. l) :: Word8)
    pair _ = Left "internal hex error"
    nibble c
      | c >= '0' && c <= '9' = Right (fromEnum c - fromEnum '0')
      | c >= 'a' && c <= 'f' = Right (fromEnum c - fromEnum 'a' + 10)
      | c >= 'A' && c <= 'F' = Right (fromEnum c - fromEnum 'A' + 10)
      | otherwise = Left ("invalid hex character " ++ show c)
