package util

import (
  "golang.org/x/crypto/argon2"
  "fmt"
  "io"
  "crypto/aes"
  "crypto/cipher"
  "crypto/hmac"
  "crypto/rand"
  "errors"
  "os"
  "github.com/golang/glog"
  "bytes"
  "crypto/sha256"
  "encoding/base64"
  "crypto/rsa"
  "encoding/pem"
  "crypto/x509"
  "strings"
)

// ----------------------------------------------------------------------------

func B64EncodeToString(src []byte) string {
  return base64.URLEncoding.EncodeToString(src)
}

// ----------------------------------------------------------------------------

func B64DecodeString(s string) ([]byte, error) {
  return base64.URLEncoding.DecodeString(s)
}

// ----------------------------------------------------------------------------

func SecureBytes(n int) []byte {
  key := make([]byte, n)
  if _, err := rand.Read(key); err != nil {
    glog.Errorln("failed to generate key:", err.Error())
    panic(err.Error())
  }

  return key
}

// ----------------------------------------------------------------------------

func GenKey32() []byte {
  return SecureBytes(32)
}

type Hasher interface {
  Hash(salt, in []byte) []byte
}

type Argon2Hasher struct {
  timeCost  uint32
  memory    uint32
  threads   uint8
  keyLength uint32
  version   int32
}

// ----------------------------------------------------------------------------

func NewHasher() *Argon2Hasher {
  // https://www.rfc-editor.org/rfc/rfc9106.html#name-parameter-choice
  // ~9s: macbook pro 2020 (OSv14.6.1), 2GHz Quad-Core i5, 16G 3733 MHz LPDDR4X
  hasher := new(Argon2Hasher)
  hasher.timeCost = 2
  hasher.memory = 8 * 1024 * 1024 // 8GBs
  hasher.threads = 8
  hasher.keyLength = 32
  hasher.version = argon2.Version
  return hasher
}

// ----------------------------------------------------------------------------

func (h *Argon2Hasher) Hash(salt, in []byte) []byte {
  return argon2.IDKey(in, salt, h.timeCost, h.memory, h.threads, h.keyLength)
}

// ----------------------------------------------------------------------------

func EncryptFile(inFile, outFile string, key []byte) error {
  // Open the original file for reading
  originalFile, err := os.Open(inFile)
  if err != nil {
    glog.Errorln("failed to open file:", err.Error())
    return err
  }
  defer originalFile.Close()

  encStream, err := EncryptStream(originalFile, key)
  if err != nil {
    glog.Errorln("failed to encrypt file:", err.Error())
    return err
  }

  if err := AtomicWriteFile(outFile, encStream); err != nil {
    glog.Errorln("failed to write the encrypted file:", err.Error())
    return err
  }

  return nil
}

// ----------------------------------------------------------------------------

func EncryptBytes(input, key []byte) ([]byte, error) {
  reader, err := EncryptStream(bytes.NewReader(input), key)
  if err != nil {
    return []byte{}, err
  }

  return io.ReadAll(reader)
}

// ----------------------------------------------------------------------------

// https://csrc.nist.gov/csrc/media/Events/2023/third-workshop-on-block-cipher-modes-of-operation/documents/accepted-papers/Practical%20Challenges%20with%20AES-GCM.pdf
// consider aes-xts instead which can be used for disk-encryption.

func EncryptStream(input io.Reader, key []byte) (io.Reader, error) {
  if len(key) != 32 {
    errMsg := fmt.Sprintf("unsupported key size: %d", len(key))
    glog.Errorln(errMsg)
    return nil, errors.New(errMsg)
  }

  fileData, err := io.ReadAll(input)
  if err != nil {
    glog.Errorln("failed to read from input:", err.Error())
    return nil, err
  }

  // Create a new AES-256 cipher block
  block, err := aes.NewCipher(key)
  if err != nil {
    glog.Errorln("failed to create AES cipher:", err.Error())
    return nil, err
  }

  // Use GCM mode with the cipher block
  aesGCM, err := cipher.NewGCM(block)
  if err != nil {
    glog.Errorln("failed to create GCM:", err.Error())
    return nil, err
  }

  // Generate a random nonce
  nonce := make([]byte, aesGCM.NonceSize())
  if _, err := rand.Read(nonce); err != nil {
    glog.Errorln("failed to read nonce:", err.Error())
    return nil, err
  }

  ciphertext := aesGCM.Seal(nonce, nonce, fileData, nil)

  return bytes.NewReader(ciphertext), nil
}

// ----------------------------------------------------------------------------

func DecryptBytes(input, key []byte) ([]byte, error) {
  reader, err := DecryptStream(bytes.NewReader(input), key)
  if err != nil {
    return []byte{}, err
  }

  return io.ReadAll(reader)
}

// ----------------------------------------------------------------------------

func DecryptStream(input io.Reader, key []byte) (io.Reader, error) {
  ciphertext, err := io.ReadAll(input)
  if err != nil {
    wErr := fmt.Errorf("failed to read ciphertext: %w", err)
    glog.Errorln(wErr.Error())
    return nil, wErr
  }

  if len(ciphertext) < 12 {
    return nil, fmt.Errorf("ciphertext too short")
  }

  nonce, ciphertext := ciphertext[:12], ciphertext[12:]

  // Create a new AES-256 cipher block
  block, err := aes.NewCipher(key)
  if err != nil {
    wErr := fmt.Errorf("failed to create AES cipher: %w", err)
    glog.Errorln(wErr.Error())
    return nil, wErr
  }

  // Use GCM mode with the cipher block
  aesGCM, err := cipher.NewGCM(block)
  if err != nil {
    wErr := fmt.Errorf("failed to create GCM: %w", err)
    glog.Errorln(wErr.Error())
    return nil, wErr
  }

  plaintext, err := aesGCM.Open(nil, nonce, ciphertext, nil)
  if err != nil {
    wErr := fmt.Errorf("failed to decrypt ciphertext: %w", err)
    glog.Errorln(wErr.Error())
    return nil, wErr
  }

  return bytes.NewReader(plaintext), nil
}

// rename funcs for more obscurity? (minor protection against de-compilation?)

// ----------------------------------------------------------------------------

func Sum(in []byte) string {
  s := sha256.Sum256(in)
  return B64EncodeToString(s[:])
}

// ----------------------------------------------------------------------------

// AssetName returns the on-disk name of the asset served at 'urlPath'.
// The name is keyed with the DEK so that URL paths can't be confirmed (or
// enumerated) from the asset store alone.
func AssetName(dek []byte, urlPath string) string {
  // Derive a dedicated key instead of reusing the AES key for HMAC.
  kdf := hmac.New(sha256.New, dek)
  kdf.Write([]byte("sserv/asset-name-key/v1"))

  mac := hmac.New(sha256.New, kdf.Sum(nil))
  mac.Write([]byte(urlPath))
  return B64EncodeToString(mac.Sum(nil))
}

// ----------------------------------------------------------------------------

func SecF() string {
  f := []byte{0x61, 0x32, 0x56, 0x6b, 0x65, 0x57, 0x56, 0x72}
  return Sum(f)
}

// ----------------------------------------------------------------------------

// LoadPublicKey reads the public key from a PEM encoded file
func readPemFile(fpath string) (*pem.Block, error) {
  pemData, err := os.ReadFile(fpath)
  if err != nil {
    return nil, fmt.Errorf("failed to read PEM file: %w", err)
  }

  block, _ := pem.Decode(pemData)
  if block == nil {
    return nil, fmt.Errorf("failed to decode PEM block")
  }

  return block, nil
}

// ----------------------------------------------------------------------------

// LoadKey reads the key from a PEM encoded file.
func LoadKey(fpath string, isPrivate bool) (any, error) {
  pemBlock, err := readPemFile(fpath)
  if err != nil {
    glog.Errorln("failed to read public key file:", err.Error())
    return nil, err
  }

  // magic strings?
  if isPrivate {
    if !strings.Contains(pemBlock.Type, "PRIVATE KEY") {
      return nil, errors.New("failed decoding private key PEM block: " + fpath)
    }

    return x509.ParsePKCS8PrivateKey(pemBlock.Bytes)
  } else {
    if !strings.Contains(pemBlock.Type, "PUBLIC KEY") {
      return nil, errors.New("failed to decode pub key PEM block: " + fpath)
    }

    return x509.ParsePKIXPublicKey(pemBlock.Bytes)
  }
}

// ----------------------------------------------------------------------------

// LoadPublicKey reads the public key from a PEM encoded file
func LoadPublicKey(fpath string) (*rsa.PublicKey, error) {
  pubKey, err := LoadKey(fpath, false /* isPrivate */)
  if err != nil {
    wErr := fmt.Errorf("failed to parse the public key: %w", err)
    return nil, wErr
  }

  switch pub := pubKey.(type) {
  case *rsa.PublicKey:
    return pub, nil
  // Add support as needed.
  default:
    return nil, errors.New("unsupported public key: " + fpath)
  }
}

// ----------------------------------------------------------------------------

func getMaxPlainTextSizeAllowed(pubKey *rsa.PublicKey) int {
  return pubKey.Size() - 2*sha256.Size - 3 // conservatively off-by-one
}

// ----------------------------------------------------------------------------

// EncryptWithPublicKey encrypts the given message using the public key.
func EncryptWithPublicKey(pubKey *rsa.PublicKey,
  msg []byte) ([]byte, error) {
  maxMsgLen := getMaxPlainTextSizeAllowed(pubKey)
  if len(msg) > maxMsgLen {
    return nil, errors.New(fmt.Sprintf(
      "failed to encrypt: message too long:%d vs %d", len(msg), maxMsgLen))
  }

  ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pubKey,
    msg, []byte("") /* label */)
  if err != nil {
    return nil, err
  }

  return ciphertext, nil
}

// ----------------------------------------------------------------------------

func PotentiallyLossyEncrypt(pubKey *rsa.PublicKey,
  msg []byte) (int, []byte, error) {
  maxMsgLen := getMaxPlainTextSizeAllowed(pubKey)
  if len(msg) <= maxMsgLen {
    // Avoided byte arr copy
    ciphertext, err := EncryptWithPublicKey(pubKey, msg)
    return len(msg), ciphertext, err
  }

  plainText := msg[:maxMsgLen]
  ciphertext, err := EncryptWithPublicKey(pubKey, plainText)
  return len(plainText), ciphertext, err
}

// ----------------------------------------------------------------------------
