package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
)

func TestAesGcmRoundTripStandard(t *testing.T) {
	c, err := NewStandard("LuixSchedulerDevMasterKey2026!!")
	if err != nil {
		t.Fatalf("NewStandard: %v", err)
	}

	inputs := []string{
		"",
		"hello",
		`{"token":"tk_secret_123","topic":"中文测试 🚀"}`,
	}
	for _, in := range inputs {
		enc, err := c.Encrypt(in)
		if err != nil {
			t.Fatalf("Encrypt(%q): %v", in, err)
		}
		if in != "" && enc == in {
			t.Fatalf("expected encrypted output to differ from plaintext")
		}
		dec, err := c.Decrypt(enc)
		if err != nil {
			t.Fatalf("Decrypt(%q): %v", enc, err)
		}
		if dec != in {
			t.Fatalf("round-trip mismatch: got %q, want %q", dec, in)
		}
	}
}

func TestAesGcmRoundTripURLSafe(t *testing.T) {
	c, err := NewURLSafe("secret-key-for-url-safe")
	if err != nil {
		t.Fatalf("NewURLSafe: %v", err)
	}
	plain := "payload+with/special=chars"
	enc, err := c.Encrypt(plain)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	dec, err := c.Decrypt(enc)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if dec != plain {
		t.Fatalf("got %q, want %q", dec, plain)
	}
}

func TestAesGcmJavaCompatibilityVector(t *testing.T) {
	// Construct exact Java AES/GCM/NoPadding byte layout: Base64(12-byte IV || ciphertext || 16-byte tag)
	secret := "LuixSchedulerDevMasterKey2026!!"
	plain := `{"apiKey":"sk-test-123456"}`
	iv := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

	key := sha256.Sum256([]byte(secret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, 12)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	sealed := gcm.Seal(nil, iv, []byte(plain), nil)
	combined := append(append([]byte{}, iv...), sealed...)
	encoded := base64.StdEncoding.EncodeToString(combined)

	c, err := NewStandard(secret)
	if err != nil {
		t.Fatalf("NewStandard: %v", err)
	}
	got, err := c.Decrypt(encoded)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if got != plain {
		t.Fatalf("got %q, want %q", got, plain)
	}
}

func TestAesGcmErrorsAndDecryptOrRaw(t *testing.T) {
	if _, err := NewStandard("   "); !errors.Is(err, ErrBlankSecret) {
		t.Fatalf("expected ErrBlankSecret, got %v", err)
	}

	c1, _ := NewStandard("key-1")
	c2, _ := NewStandard("key-2")

	enc, err := c1.Encrypt("sensitive")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if _, err := c2.Decrypt(enc); err == nil {
		t.Fatal("expected decryption failure with wrong key")
	}

	// Tamper last byte
	raw, _ := base64.StdEncoding.DecodeString(enc)
	raw[len(raw)-1] ^= 0xff
	tampered := base64.StdEncoding.EncodeToString(raw)
	if _, err := c1.Decrypt(tampered); err == nil {
		t.Fatal("expected decryption failure on tampered ciphertext")
	}

	if _, err := c1.Decrypt(base64.StdEncoding.EncodeToString([]byte("short"))); !errors.Is(err, ErrMalformedPayload) {
		t.Fatalf("expected ErrMalformedPayload, got %v", err)
	}

	if got := c1.DecryptOrEmpty(enc); got != "sensitive" {
		t.Fatalf("DecryptOrEmpty returned %q, want sensitive", got)
	}
	for _, value := range []string{"", "junk", tampered} {
		if got := c1.DecryptOrEmpty(value); got != "" {
			t.Fatalf("DecryptOrEmpty(%q) returned %q, want nothing", value, got)
		}
	}
	if got := c2.DecryptOrEmpty(enc); got != "" {
		t.Fatalf("DecryptOrEmpty with another key returned %q, want nothing", got)
	}

	if got := c1.DecryptOrRaw("legacy-plaintext"); got != "legacy-plaintext" {
		t.Fatalf("DecryptOrRaw returned %q, want legacy-plaintext", got)
	}
	if got := c1.DecryptOrRaw(enc); got != "sensitive" {
		t.Fatalf("DecryptOrRaw returned %q, want sensitive", got)
	}
}
