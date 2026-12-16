package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const encryptedPrefixV1 = "enc:v1:"

var (
	encryptionKey []byte
	keyMu         sync.Mutex
	keyFilePath   string
)

// ConfigureEncryptionKeyPath sets the fallback key file path (typically next to
// the SQLite database) used when FLEET_ENCRYPTION_KEY is not set.
func ConfigureEncryptionKeyPath(dbPath string) {
	keyMu.Lock()
	defer keyMu.Unlock()
	if dbPath == "" || dbPath == ":memory:" || strings.HasPrefix(dbPath, "file::memory:") {
		return
	}
	dir := filepath.Dir(dbPath)
	if dir == "" {
		dir = "."
	}
	keyFilePath = filepath.Join(dir, ".fleet_encryption_key")
}

// ResetEncryptionKeyForTest clears the cached encryption key in unit tests.
func ResetEncryptionKeyForTest() {
	keyMu.Lock()
	defer keyMu.Unlock()
	encryptionKey = nil
	keyFilePath = ""
}

func parseEncryptionKey(keyStr string) ([]byte, error) {
	keyStr = strings.TrimSpace(keyStr)
	var decoded []byte
	var err error
	if len(keyStr) == 64 {
		decoded, err = hex.DecodeString(keyStr)
	} else {
		decoded, err = base64.StdEncoding.DecodeString(keyStr)
		if err != nil && len(keyStr) == 32 {
			decoded = []byte(keyStr)
			err = nil
		}
	}
	if err != nil || len(decoded) != 32 {
		return nil, fmt.Errorf("FLEET_ENCRYPTION_KEY must be a valid 32-byte key (64 hex chars, 44 base64 chars, or 32 raw bytes), got decoded length %d", len(decoded))
	}
	return decoded, nil
}

func loadOrCreateKeyFile(path string) ([]byte, error) {
	if raw, err := os.ReadFile(path); err == nil {
		key, parseErr := parseEncryptionKey(string(raw))
		if parseErr != nil {
			return nil, fmt.Errorf("invalid persisted encryption key in %s: %w", path, parseErr)
		}
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read encryption key file %s: %w", path, err)
	}

	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate random encryption key: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create key directory: %w", err)
	}
	hexKey := hex.EncodeToString(key) + "\n"
	if err := os.WriteFile(path, []byte(hexKey), 0o600); err != nil {
		return nil, fmt.Errorf("persist encryption key to %s: %w", path, err)
	}
	log.Printf("[INFO] FLEET_ENCRYPTION_KEY not set; generated and persisted local key file at %s (mode 0600).", path)
	return key, nil
}

func InitEncryptionKey() error {
	keyMu.Lock()
	defer keyMu.Unlock()

	if len(encryptionKey) == 32 {
		return nil
	}

	if keyStr := strings.TrimSpace(os.Getenv("FLEET_ENCRYPTION_KEY")); keyStr != "" {
		decoded, err := parseEncryptionKey(keyStr)
		if err != nil {
			return err
		}
		encryptionKey = decoded
		return nil
	}

	if strings.EqualFold(strings.TrimSpace(os.Getenv("FLEET_REQUIRE_ENCRYPTION_KEY")), "true") ||
		strings.TrimSpace(os.Getenv("FLEET_REQUIRE_ENCRYPTION_KEY")) == "1" {
		return errors.New("FLEET_ENCRYPTION_KEY is required when FLEET_REQUIRE_ENCRYPTION_KEY is enabled")
	}

	targetPath := strings.TrimSpace(os.Getenv("FLEET_ENCRYPTION_KEY_FILE"))
	if targetPath == "" {
		targetPath = keyFilePath
	}
	if targetPath != "" {
		key, err := loadOrCreateKeyFile(targetPath)
		if err != nil {
			return err
		}
		encryptionKey = key
		return nil
	}

	// In-memory / unconfigured fallback (e.g., isolated unit tests without DB path)
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return fmt.Errorf("failed to generate ephemeral encryption key: %w", err)
	}
	encryptionKey = key
	log.Println("[WARNING] FLEET_ENCRYPTION_KEY not set and no key file path configured; using ephemeral in-memory key.")
	return nil
}

func EncryptCredentials(plaintext string) (string, error) {
	if err := InitEncryptionKey(); err != nil {
		return "", err
	}

	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		return "", fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("failed to create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("failed to generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return encryptedPrefixV1 + base64.StdEncoding.EncodeToString(ciphertext), nil
}

func DecryptCredentials(ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	if err := InitEncryptionKey(); err != nil {
		return "", err
	}

	strict := false
	encoded := ciphertext
	if strings.HasPrefix(ciphertext, encryptedPrefixV1) {
		strict = true
		encoded = strings.TrimPrefix(ciphertext, encryptedPrefixV1)
	}

	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		if !strict && isLegacyPlaintext(ciphertext) {
			log.Printf("[WARNING] Legacy plaintext credential record detected; re-save to encrypt at rest")
			return ciphertext, nil
		}
		return "", fmt.Errorf("failed to decode encrypted credentials: %w", err)
	}

	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		return "", fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("failed to create GCM: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		if !strict && isLegacyPlaintext(ciphertext) {
			log.Printf("[WARNING] Legacy plaintext credential record detected; re-save to encrypt at rest")
			return ciphertext, nil
		}
		return "", errors.New("encrypted credential payload is truncated or invalid")
	}

	nonce, encryptedData := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, encryptedData, nil)
	if err != nil {
		if !strict && isLegacyPlaintext(ciphertext) {
			log.Printf("[WARNING] Legacy plaintext credential record detected; re-save to encrypt at rest")
			return ciphertext, nil
		}
		return "", fmt.Errorf("failed to decrypt credentials (check FLEET_ENCRYPTION_KEY): %w", err)
	}

	return string(plaintext), nil
}

func isLegacyPlaintext(val string) bool {
	trimmed := strings.TrimSpace(val)
	return strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "-----BEGIN ")
}
