package types

import (
	"math/big"

	"github.com/ethereum/go-ethereum/common"
)

// UserOperation represents a user operation in the PAL system
// This struct is compatible with ERC-4337 but extended with ring signature fields
type UserOperation struct {
	// Standard ERC-4337 fields
	Sender               common.Address `json:"sender"`
	Nonce                *big.Int       `json:"nonce"`
	InitCode             []byte         `json:"initCode"`
	CallData             []byte         `json:"callData"`
	CallGasLimit         *big.Int       `json:"callGasLimit"`
	VerificationGasLimit *big.Int       `json:"verificationGasLimit"`
	PreVerificationGas   *big.Int       `json:"preVerificationGas"`
	MaxFeePerGas         *big.Int       `json:"maxFeePerGas"`
	MaxPriorityFeePerGas *big.Int       `json:"maxPriorityFeePerGas"`
	PaymasterAndData     []byte         `json:"paymasterAndData"`
	Signature            []byte         `json:"signature"`

	// PAL-specific ring signature fields
	RingPubKeys []common.Address `json:"ringPubKeys"` // Array of decoy public keys
	KeyImage    []byte           `json:"keyImage"`    // For linkability to prevent double-spending
}

// UserOpHash calculates the hash of a UserOperation for signing
func (op *UserOperation) Hash() common.Hash {
	// Implementation will hash all fields except signature for verification
	// This follows ERC-4337 specification
	return common.Hash{} // Placeholder - will implement proper hashing
}

// IsValid performs basic validation on the UserOperation
func (op *UserOperation) IsValid() bool {
	// Basic validation checks
	if op.Sender == (common.Address{}) {
		return false
	}
	if op.Nonce == nil || op.Nonce.Sign() < 0 {
		return false
	}
	if len(op.RingPubKeys) < 2 { // Need at least 2 keys for a ring
		return false
	}
	if len(op.KeyImage) == 0 {
		return false
	}
	return true
}

// RingSignature represents a linkable ring signature
type RingSignature struct {
	Signature []byte           `json:"signature"` // The actual ring signature
	KeyImage  []byte           `json:"keyImage"`  // Key image for linkability
	Ring      []common.Address `json:"ring"`      // Public keys in the ring
}

// DecoyPool represents a pool of decoy public keys for ring signatures
type DecoyPool struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Decoys      []DecoyAddress   `json:"decoys"`
	MinBalance  *big.Int         `json:"minBalance"`
	MaxBalance  *big.Int         `json:"maxBalance"`
	CreatedAt   int64            `json:"createdAt"`
	UpdatedAt   int64            `json:"updatedAt"`
	Active      bool             `json:"active"`
	MinRingSize int              `json:"minRingSize"`
}

// DecoyAddress represents a decoy address with its balance
type DecoyAddress struct {
	Address common.Address `json:"address"`
	Balance *big.Int       `json:"balance"`
}

// PendingUserOp represents a UserOperation in the mempool
type PendingUserOp struct {
	UserOp    *UserOperation `json:"userOp"`
	Timestamp int64          `json:"timestamp"`
	Priority  *big.Int       `json:"priority"` // Based on fees for priority queue
}