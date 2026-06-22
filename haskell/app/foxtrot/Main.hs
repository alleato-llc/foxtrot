-- | The foxtrot CLI: ChaCha-Poly1305 authenticated encryption over files or
-- stdio. It supports the ChaCha8/12/20-Poly1305 and XChaCha20-Poly1305 variants
-- via --variant, using only base + bytestring plus the foxtrot library.
--
-- The on-disk layout is the standard combined-AEAD framing: encrypt writes the
-- ciphertext followed by the 16-byte tag, and decrypt expects the same. The
-- other foxtrot CLIs use the identical layout, so their outputs decrypt across
-- all ports.
module Main (main) where

import           Control.Monad        (when)
import           Data.Bits            (shiftL, (.|.))
import qualified Data.ByteString      as B
import           Data.Char            (toLower)
import           Data.Word            (Word8)
import           System.Environment   (getArgs)
import           System.Exit          (exitFailure)
import           System.IO            (hPutStrLn, stderr, stdin, stdout)
import qualified System.IO            as IO

import qualified Foxtrot.ChaChaPoly1305 as A

version :: String
version = "0.1.0"

usage :: String
usage = unlines
  [ "foxtrot - ChaCha-Poly1305 authenticated encryption (RFC 8439 + variants)"
  , ""
  , "USAGE:"
  , "    foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]"
  , ""
  , "ARGS:"
  , "    encrypt    input is plaintext; output is ciphertext followed by the 16-byte tag"
  , "    decrypt    input is ciphertext followed by the 16-byte tag; output is plaintext"
  , ""
  , "OPTIONS:"
  , "    --key <hex>       32-byte key, hex-encoded (64 hex chars)         [required]"
  , "    --nonce <hex>     nonce, hex-encoded; 12 bytes (24 hex chars), or"
  , "                      24 bytes (48 hex chars) for xchacha20           [required]"
  , "    --variant <name>  chacha8 | chacha12 | chacha20 | xchacha20       [default: chacha20]"
  , "    --aad <hex>       associated data, hex-encoded                    [default: empty]"
  , "    --in <path>       input file                                      [default: stdin]"
  , "    --out <path>      output file                                     [default: stdout]"
  , "    -h, --help        print this help and exit"
  , "    --version         print the version and exit"
  , ""
  , "VARIANTS:"
  , "    chacha20    the standard ChaCha20-Poly1305 (RFC 8439)"
  , "    xchacha20   24-byte nonce (safe to pick at random); standard, draft-verified"
  , "    chacha12    reduced-round speed variant; nonstandard, no official vectors"
  , "    chacha8     reduced-round speed variant; nonstandard, no official vectors"
  , ""
  , "A key and nonce must never be reused together for two different messages."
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
    Left err -> pure (Left err)
    Right opts -> runOpts encrypting opts

data Opts = Opts
  { oKey     :: String
  , oNonce   :: String
  , oAad     :: String
  , oVariant :: String
  , oIn      :: Maybe FilePath
  , oOut     :: Maybe FilePath
  }

emptyOpts :: Opts
emptyOpts = Opts "" "" "" "" Nothing Nothing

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
  case prepare of
    Left err -> pure (Left err)
    Right (variant, key, nonce, aad) -> do
      input <- readInput (oIn opts)
      case process variant key nonce aad input of
        Left err  -> pure (Left err)
        Right out -> writeOutput (oOut opts) out >> pure (Right ())
  where
    prepare = do
      variant <- parseVariant (oVariant opts)
      when (null (oKey opts)) (Left "--key is required")
      when (null (oNonce opts)) (Left "--nonce is required")
      key <- mapErr "key" (unhex (oKey opts))
      when (B.length key /= 32) (Left ("key must be 32 bytes, got " ++ show (B.length key)))
      nonce <- mapErr "nonce" (unhex (oNonce opts))
      aad <- if null (oAad opts) then Right B.empty else mapErr "aad" (unhex (oAad opts))
      Right (variant, key, nonce, aad)

    process variant key nonce aad input
      | encrypting =
          case A.seal variant key nonce aad input of
            Left err -> Left (aeadErr variant err)
            Right (ct, tag) -> Right (ct `B.append` tag)
      | otherwise =
          if B.length input < A.tagSize
            then Left "input is too short to contain a tag"
            else
              let (ct, tag) = B.splitAt (B.length input - A.tagSize) input
              in case A.open variant key nonce aad ct tag of
                   Left err -> Left (aeadErr variant err)
                   Right pt -> Right pt

parseVariant :: String -> Either String A.Variant
parseVariant name =
  case map toLower name of
    ""          -> Right A.ChaCha20Poly1305
    "chacha20"  -> Right A.ChaCha20Poly1305
    "chacha8"   -> Right A.ChaCha8Poly1305
    "chacha12"  -> Right A.ChaCha12Poly1305
    "xchacha20" -> Right A.XChaCha20Poly1305
    _           -> Left ("unknown variant " ++ show name ++ " (chacha8|chacha12|chacha20|xchacha20)")

aeadErr :: A.Variant -> String -> String
aeadErr variant err
  | err == "incorrect nonce length for variant" =
      let n = A.nonceSize variant
      in "--nonce must be " ++ show n ++ " bytes (" ++ show (n * 2) ++ " hex chars) for this variant"
  | err == "message authentication failed" = "authentication failed"
  | otherwise = err

mapErr :: String -> Either String a -> Either String a
mapErr prefix = either (\e -> Left (prefix ++ ": " ++ e)) Right

readInput :: Maybe FilePath -> IO B.ByteString
readInput Nothing     = IO.hSetBinaryMode stdin True >> B.hGetContents stdin
readInput (Just path) = B.readFile path

writeOutput :: Maybe FilePath -> B.ByteString -> IO ()
writeOutput Nothing out     = IO.hSetBinaryMode stdout True >> B.hPut stdout out
writeOutput (Just path) out = B.writeFile path out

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
