-- | The signet CLI: a Poly1305 one-time MAC (RFC 8439) over a file or stdin. It
-- uses only base + bytestring plus the foxtrot library.
--
-- Poly1305 is a ONE-TIME MAC: a key must authenticate exactly one message.
-- Reusing a key for a second message leaks the key and is a complete break. This
-- tool exposes the raw primitive; for general use prefer the foxtrot AEAD, which
-- derives a fresh one-time key per message.
module Main (main) where

import           Control.Monad      (when)
import           Data.Bits          (shiftL, shiftR, xor, (.&.), (.|.))
import qualified Data.ByteString    as B
import           Data.Word          (Word8)
import           System.Environment (getArgs)
import           System.Exit        (exitFailure, exitSuccess)
import           System.IO          (hPutStrLn, stderr, stdin)
import qualified System.IO          as IO

import qualified Foxtrot.Poly1305   as P

version :: String
version = "0.1.0"

tagSize :: Int
tagSize = 16

usage :: String
usage = unlines
  [ "signet - Poly1305 one-time MAC (RFC 8439)"
  , ""
  , "An educational implementation that has not been audited: do not use it to"
  , "protect real data."
  , ""
  , "USAGE:"
  , "    signet --key <hex> [--in <path>] [--verify <hex>]"
  , ""
  , "Computes the 16-byte Poly1305 tag of a message under a 32-byte ONE-TIME key."
  , ""
  , "WARNING: Poly1305 is a ONE-TIME MAC. A key must authenticate exactly one"
  , "message; reusing a key for a second message leaks the key and is a complete"
  , "break. If that is not exactly what you want, use the foxtrot AEAD instead, which"
  , "derives a fresh one-time key per message for you."
  , ""
  , "OPTIONS:"
  , "    --key <hex>      32-byte one-time key, hex-encoded (64 hex chars) [required]"
  , "    --in <path>      message file                                    [default: stdin]"
  , "    --verify <hex>   expected tag (32 hex chars); compares in constant time and"
  , "                     exits 0 on match, 1 on mismatch (prints nothing on stdout)"
  , "    -h, --help       print this help and exit"
  , "    --version        print the version and exit"
  , ""
  , "With no --verify, prints the tag as lowercase hex."
  ]

main :: IO ()
main = do
  args <- getArgs
  res <- run args
  case res of
    Left err    -> hPutStrLn stderr ("signet: " ++ err) >> exitFailure
    Right True  -> exitSuccess
    Right False -> exitFailure

data Opts = Opts
  { oKey    :: String
  , oIn     :: Maybe FilePath
  , oVerify :: String
  }

emptyOpts :: Opts
emptyOpts = Opts "" Nothing ""

-- run returns Right False only for a clean verification mismatch (exit 1, no error).
run :: [String] -> IO (Either String Bool)
run args
  | any (`elem` ["-h", "--help"]) args = putStr usage >> pure (Right True)
  | "--version" `elem` args = putStrLn ("signet " ++ version) >> pure (Right True)
  | otherwise =
      case parseOpts args of
        Left err   -> pure (Left err)
        Right opts -> runOpts opts

parseOpts :: [String] -> Either String Opts
parseOpts = go emptyOpts
  where
    go acc [] = Right acc
    go acc (flag : more) =
      case flag of
        "--key"    -> withVal (\v -> acc { oKey = v })
        "--in"     -> withVal (\v -> acc { oIn = Just v })
        "--verify" -> withVal (\v -> acc { oVerify = v })
        _          -> Left ("unknown option " ++ show flag ++ "\n\n" ++ usage)
      where
        withVal f =
          case more of
            (v : rest') -> go (f v) rest'
            []          -> Left (flag ++ " needs a value")

runOpts :: Opts -> IO (Either String Bool)
runOpts opts =
  case prepare of
    Left err  -> pure (Left err)
    Right key -> do
      message <- readInput (oIn opts)
      let tag = P.mac key message
      if null (oVerify opts)
        then putStrLn (toHex tag) >> pure (Right True)
        else case mapErr "verify" (unhex (oVerify opts)) of
          Left err -> pure (Left err)
          Right expected
            | B.length expected /= tagSize ->
                pure (Left ("expected tag must be " ++ show tagSize ++ " bytes, got " ++ show (B.length expected)))
            | otherwise -> pure (Right (constantTimeEq tag expected))
  where
    prepare = do
      when (null (oKey opts)) (Left "--key is required")
      key <- mapErr "key" (unhex (oKey opts))
      when (B.length key /= 32) (Left ("key must be 32 bytes, got " ++ show (B.length key)))
      Right key

mapErr :: String -> Either String a -> Either String a
mapErr prefix = either (\e -> Left (prefix ++ ": " ++ e)) Right

readInput :: Maybe FilePath -> IO B.ByteString
readInput Nothing     = IO.hSetBinaryMode stdin True >> B.hGetContents stdin
readInput (Just path) = B.readFile path

constantTimeEq :: B.ByteString -> B.ByteString -> Bool
constantTimeEq a b
  | B.length a /= B.length b = False
  | otherwise = B.foldl' (\acc w -> acc .|. w) 0 (B.packZipWith xor a b) == 0

toHex :: B.ByteString -> String
toHex = concatMap byteHex . B.unpack
  where
    byteHex w = [ digit (w `shiftR` 4), digit (w .&. 0x0f) ]
    digit n | n < 10    = toEnum (fromEnum '0' + fromIntegral n)
            | otherwise = toEnum (fromEnum 'a' + fromIntegral n - 10)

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
