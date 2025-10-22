// +build !cgo

package crypto

import (
	"crypto/sha256"
	"errors"
)

// Mock BLS types and functions for CGO-disabled builds
type mockSecretKey struct {
	key []byte
}

type mockPublicKey struct {
	key []byte
}

type mockSign struct {
	sig []byte
}

// Mock BLS initialization
func init() {
	// No-op for mock implementation
}

// Mock BLS functions
func (sk *mockSecretKey) SetLittleEndian(data []byte) error {
	if len(data) != 32 {
		return errors.New("invalid key length")
	}
	sk.key = make([]byte, 32)
	copy(sk.key, data)
	return nil
}

func (sk *mockSecretKey) GetPublicKey() *mockPublicKey {
	// Generate a deterministic public key from private key
	hash := sha256.Sum256(sk.key)
	return &mockPublicKey{key: hash[:]}
}

func (sk *mockSecretKey) SignByte(message []byte) *mockSign {
	// Create a mock signature by hashing private key + message
	combined := append(sk.key, message...)
	hash := sha256.Sum256(combined)
	sig := make([]byte, 96) // BLS signature size
	copy(sig, hash[:])
	return &mockSign{sig: sig}
}

func (s *mockSign) Serialize() []byte {
	return s.sig
}

func (s *mockSign) Deserialize(data []byte) error {
	if len(data) != 96 {
		return errors.New("invalid signature length")
	}
	s.sig = make([]byte, 96)
	copy(s.sig, data)
	return nil
}

func (s *mockSign) VerifyByte(pubKey *mockPublicKey, message []byte) bool {
	// Mock verification - always return true for simplicity
	// In a real implementation, this would verify the signature
	return len(s.sig) == 96 && len(pubKey.key) == 32
}

func (pk *mockPublicKey) Deserialize(data []byte) error {
	if len(data) < 32 {
		return errors.New("invalid public key length")
	}
	pk.key = make([]byte, 32)
	copy(pk.key, data[:32])
	return nil
}

// Replace BLS types with mock types
type SecretKey = mockSecretKey
type PublicKey = mockPublicKey
type Sign = mockSign

// Mock BLS constants
const (
	BLS12_381 = 0
	EthModeDraft07 = 0
)

// Mock BLS functions
func Init(curve int) error {
	return nil
}

func SetETHmode(mode int) error {
	return nil
}