package types

import (
	"bytes"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

// PrivateTransaction represents a transaction with ring signature privacy
type PrivateTransaction struct {
	// Original transaction data
	From     common.Address `json:"from"`
	To       *common.Address `json:"to"`
	Value    *big.Int       `json:"value"`
	Data     []byte         `json:"data"`
	Gas      uint64         `json:"gas"`
	GasPrice *big.Int       `json:"gasPrice"`
	Nonce    uint64         `json:"nonce"`

	// Ring signature fields for privacy
	RingPubKeys []common.Address `json:"ringPubKeys"` // Decoy addresses
	KeyImage    []byte           `json:"keyImage"`    // Prevents double spending
	Signature   []byte           `json:"signature"`   // Ring signature

	// Metadata
	Hash      common.Hash `json:"hash"`
	Timestamp int64       `json:"timestamp"`
}

// PendingPrivateTx represents a private transaction in the mempool
type PendingPrivateTx struct {
	Tx        *PrivateTransaction `json:"tx"`
	Priority  int64               `json:"priority"`
	Timestamp int64               `json:"timestamp"`
	Index     int                 `json:"-"` // For heap interface
}

// TransactionType represents the type of transaction
type TransactionType int

const (
	TransactionTypeTransfer TransactionType = iota // ETH transfer
	TransactionTypeERC20                           // ERC20 token transfer
	TransactionTypeOther                           // Other contract interaction
)

// IsPrivacyEligible checks if a transaction is eligible for privacy enhancement
func (pt *PrivateTransaction) IsPrivacyEligible() bool {
	// Only handle ETH transfers and ERC20 token transfers
	if pt.To == nil {
		return false // Contract creation
	}

	// ETH transfer (empty data)
	if len(pt.Data) == 0 && pt.Value != nil && pt.Value.Sign() > 0 {
		return true
	}

	// ERC20 transfer (check for transfer function signature)
	if len(pt.Data) >= 4 {
		// transfer(address,uint256) = 0xa9059cbb
		transferSig := []byte{0xa9, 0x05, 0x9c, 0xbb}
		if bytes.Equal(pt.Data[:4], transferSig) {
			return true
		}
		// transferFrom(address,address,uint256) = 0x23b872dd
		transferFromSig := []byte{0x23, 0xb8, 0x72, 0xdd}
		if bytes.Equal(pt.Data[:4], transferFromSig) {
			return true
		}
	}

	return false
}

// GetTransactionType determines the type of transaction
func (pt *PrivateTransaction) GetTransactionType() TransactionType {
	if len(pt.Data) == 0 {
		return TransactionTypeTransfer
	}

	if len(pt.Data) >= 4 {
		// Check for ERC20 function signatures
		transferSig := []byte{0xa9, 0x05, 0x9c, 0xbb}
		transferFromSig := []byte{0x23, 0xb8, 0x72, 0xdd}
		
		if bytes.Equal(pt.Data[:4], transferSig) || bytes.Equal(pt.Data[:4], transferFromSig) {
			return TransactionTypeERC20
		}
	}

	return TransactionTypeOther
}

// ToEthereumTx converts PrivateTransaction to standard Ethereum transaction
func (pt *PrivateTransaction) ToEthereumTx() *types.Transaction {
	return types.NewTx(&types.LegacyTx{
		Nonce:    pt.Nonce,
		GasPrice: pt.GasPrice,
		Gas:      pt.Gas,
		To:       pt.To,
		Value:    pt.Value,
		Data:     pt.Data,
	})
}

// CalculateHash calculates the hash of the private transaction
func (pt *PrivateTransaction) CalculateHash() common.Hash {
	// Implementation will hash all fields for unique identification
	return common.Hash{} // Placeholder
}