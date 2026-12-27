package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	ivLengthBytes = 12
)

// Encoding selects the Base64 variant for serialized IV || ciphertext || tag payloads.
type Encoding int

const (
	// EncodingStandardBase64 matches Java Base64.getEncoder() (padded standard Base64).
	EncodingStandardBase64 Encoding = iota
	// EncodingURLSafeBase64 matches Java Base64.getUrlEncoder().withoutPadding().
	EncodingURLSafeBase64
)

var (
	ErrBlankSecret      = errors.New("crypto: masterSecret must not be blank")
	ErrMalformedPayload = errors.New("crypto: encrypted payload is malformed")
	ErrDecryptionFailed = errors.New("crypto: failed to decrypt payload")
)

// AesGcmCrypto is a thread-safe AES-256-GCM authenticated encryption helper
// byte-for-byte compatible with Java com.luixtech.core.crypto.AesGcmCrypto.
//
// Key derivation uses SHA-256(masterSecret) -> 32-byte AES-256 key.
// Ciphertext layout: Base64(12-byte random IV || ciphertext || 16-byte GCM tag).
type AesGcmCrypto struct {
	gcm      cipher.AEAD
	encoding Encoding
}

// New creates an AesGcmCrypto instance with the specified Base64 encoding.
func New(masterSecret string, encoding Encoding) (*AesGcmCrypto, error) {
	if strings.TrimSpace(masterSecret) == "" {
		return nil, ErrBlankSecret
	}
	key := sha256.Sum256([]byte(masterSecret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("crypto: init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, ivLengthBytes)
	if err != nil {
		return nil, fmt.Errorf("crypto: init gcm: %w", err)
	}
	return &AesGcmCrypto{
		gcm:      gcm,
		encoding: encoding,
	}, nil
}

// NewStandard creates an instance using standard padded Base64 encoding.
func NewStandard(masterSecret string) (*AesGcmCrypto, error) {
	return New(masterSecret, EncodingStandardBase64)
}

// NewURLSafe creates an instance using URL-safe unpadded Base64 encoding.
func NewURLSafe(masterSecret string) (*AesGcmCrypto, error) {
	return New(masterSecret, EncodingURLSafeBase64)
}

// MustStandard panics if masterSecret is blank or invalid.
func MustStandard(masterSecret string) *AesGcmCrypto {
	c, err := NewStandard(masterSecret)
	if err != nil {
		panic(err)
	}
	return c
}

// Encrypt encrypts UTF-8 plaintext into Base64(IV || ciphertext || tag).
// Empty strings are returned unchanged.
func (c *AesGcmCrypto) Encrypt(plainText string) (string, error) {
	if plainText == "" {
		return "", nil
	}
	nonce := make([]byte, ivLengthBytes)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("crypto: generate iv: %w", err)
	}
	combined := c.gcm.Seal(nonce, nonce, []byte(plainText), nil)
	return c.encode(combined), nil
}

// Decrypt decrypts a payload produced by Encrypt or Java AesGcmCrypto.encrypt.
// Empty strings are returned unchanged.
func (c *AesGcmCrypto) Decrypt(cipherText string) (string, error) {
	if cipherText == "" {
		return "", nil
	}
	combined, err := c.decode(cipherText)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrDecryptionFailed, err)
	}
	if len(combined) <= ivLengthBytes+c.gcm.Overhead() {
		return "", ErrMalformedPayload
	}
	nonce := combined[:ivLengthBytes]
	sealed := combined[ivLengthBytes:]
	plain, err := c.gcm.Open(nil, nonce, sealed, nil)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrDecryptionFailed, err)
	}
	return string(plain), nil
}

// DecryptOrRaw attempts to decrypt value; returns value unchanged if it is not valid ciphertext.
func (c *AesGcmCrypto) DecryptOrRaw(value string) string {
	if value == "" {
		return value
	}
	plain, err := c.Decrypt(value)
	if err != nil {
		return value
	}
	return plain
}

// DecryptOrEmpty returns the plain value, or "" when it cannot be decrypted, for example because it
// was encrypted with another key.
func (c *AesGcmCrypto) DecryptOrEmpty(value string) string {
	plain, err := c.Decrypt(value)
	if err != nil {
		return ""
	}
	return plain
}

func (c *AesGcmCrypto) encode(data []byte) string {
	if c.encoding == EncodingURLSafeBase64 {
		return base64.RawURLEncoding.EncodeToString(data)
	}
	return base64.StdEncoding.EncodeToString(data)
}

func (c *AesGcmCrypto) decode(encoded string) ([]byte, error) {
	if c.encoding == EncodingURLSafeBase64 {
		return base64.RawURLEncoding.DecodeString(encoded)
	}
	return base64.StdEncoding.DecodeString(encoded)
}
