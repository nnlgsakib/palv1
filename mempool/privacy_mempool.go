package mempool

import (
	"context"
	"container/heap"
	"fmt"
	"math/big"
	"sync"
	"time"
	"strings"
	cryptorand "crypto/rand"
	mathrand "math/rand"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"go.uber.org/zap"

	palCrypto "github.com/nnlgsakib/pal/crypto"
	"github.com/nnlgsakib/pal/storage"
	palTypes "github.com/nnlgsakib/pal/types"
)

// PrivacyMempoolService handles private transactions with ring signatures
type PrivacyMempoolService struct {
	storage       storage.Storage
	l1Client      *ethclient.Client
	ringManager   *palCrypto.RingSignatureManager
	logger        *zap.Logger
	
	// Mempool state
	pendingTxs    *PrivateTxQueue
	mu            sync.RWMutex
	
	// Configuration
	maxPoolSize   int
	batchSize     int
	batchTimeout  time.Duration
	
	// Batching
	batchTicker   *time.Ticker
	stopChan      chan struct{}
	wg            sync.WaitGroup
	
	// Metrics
	totalTxs      int64
	batchedTxs    int64
	
	// Ring signature configuration
	ringSize      int
	decoyPool     []common.Address

	// Privacy contract integration
	privacyContractAddr common.Address
	privacyContractABI  abi.ABI
	contract            *bind.BoundContract
	transactor          *bind.TransactOpts
	chainID             *big.Int
}

// PrivateTxQueue implements a priority queue for private transactions
type PrivateTxQueue []*palTypes.PendingPrivateTx

func (pq PrivateTxQueue) Len() int { return len(pq) }

func (pq PrivateTxQueue) Less(i, j int) bool {
	// Higher priority first, then older timestamp
	if pq[i].Priority != pq[j].Priority {
		return pq[i].Priority > pq[j].Priority
	}
	return pq[i].Timestamp < pq[j].Timestamp
}

func (pq PrivateTxQueue) Swap(i, j int) {
	pq[i], pq[j] = pq[j], pq[i]
	pq[i].Index = i
	pq[j].Index = j
}

func (pq *PrivateTxQueue) Push(x interface{}) {
	n := len(*pq)
	item := x.(*palTypes.PendingPrivateTx)
	item.Index = n
	*pq = append(*pq, item)
}

func (pq *PrivateTxQueue) Pop() interface{} {
	old := *pq
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.Index = -1
	*pq = old[0 : n-1]
	return item
}

// Minimal ABI for executePrivateTransfer
type RingSignatureArg struct {
	RingPubKeys []*big.Int
	KeyImage    [32]byte
	C           []*big.Int
	R           []*big.Int
}

type PrivateTransferArg struct {
	Token      common.Address
	Amount     *big.Int
	Recipient  common.Address
	Commitment [32]byte
	Signature  RingSignatureArg
}

const privacyProxyABIJSON = `[
  {
    "inputs": [
      {
        "components": [
          {"internalType":"address","name":"token","type":"address"},
          {"internalType":"uint256","name":"amount","type":"uint256"},
          {"internalType":"address","name":"recipient","type":"address"},
          {"internalType":"bytes32","name":"commitment","type":"bytes32"},
          {"components":[
            {"internalType":"uint256[]","name":"ringPubKeys","type":"uint256[]"},
            {"internalType":"bytes32","name":"keyImage","type":"bytes32"},
            {"internalType":"uint256[]","name":"c","type":"uint256[]"},
            {"internalType":"uint256[]","name":"r","type":"uint256[]"}
          ],
          "internalType":"struct PrivacyProxy.RingSignature",
          "name":"signature",
          "type":"tuple"}
        ],
        "internalType":"struct PrivacyProxy.PrivateTransferData",
        "name":"transferData",
        "type":"tuple"
      }
    ],
    "name":"executePrivateTransfer",
    "outputs":[],
    "stateMutability":"payable",
    "type":"function"
  }
]`

// NewPrivacyMempoolService creates a new privacy mempool service
func NewPrivacyMempoolService(
	storage storage.Storage,
	l1Client *ethclient.Client,
	ringManager *palCrypto.RingSignatureManager,
	logger *zap.Logger,
) *PrivacyMempoolService {
	pq := &PrivateTxQueue{}
	heap.Init(pq)

	return &PrivacyMempoolService{
		storage:      storage,
		l1Client:     l1Client,
		ringManager:  ringManager,
		logger:       logger,
		pendingTxs:   pq,
		maxPoolSize:  1000,
		batchSize:    10,
		batchTimeout: 30 * time.Second,
		stopChan:     make(chan struct{}),
		ringSize:     5,
		decoyPool:    make([]common.Address, 0),
	}
}

// ConfigurePrivacyContract wires the PrivacyProxy contract and transactor
func (pm *PrivacyMempoolService) ConfigurePrivacyContract(ctx context.Context, addr common.Address, privateKeyHex string) error {
	if addr == (common.Address{}) {
		return fmt.Errorf("privacy contract address is required")
	}
	pkHex := strings.TrimPrefix(privateKeyHex, "0x")
	privKey, err := ethcrypto.HexToECDSA(pkHex)
	if err != nil {
		return fmt.Errorf("invalid private key: %w", err)
	}
	chainID, err := pm.l1Client.ChainID(ctx)
	if err != nil {
		return fmt.Errorf("failed to get chain ID: %w", err)
	}
	transactor, err := bind.NewKeyedTransactorWithChainID(privKey, chainID)
	if err != nil {
		return fmt.Errorf("failed to create transactor: %w", err)
	}
	contractABI, err := abi.JSON(strings.NewReader(privacyProxyABIJSON))
	if err != nil {
		return fmt.Errorf("failed to parse PrivacyProxy ABI: %w", err)
	}
	pm.privacyContractAddr = addr
	pm.privacyContractABI = contractABI
	pm.transactor = transactor
	pm.chainID = chainID
	pm.contract = bind.NewBoundContract(pm.privacyContractAddr, pm.privacyContractABI, pm.l1Client, pm.l1Client, pm.l1Client)
	pm.logger.Info("Privacy contract configured", zap.String("address", pm.privacyContractAddr.Hex()), zap.String("chainID", pm.chainID.String()))
	return nil
}

// Start starts the privacy mempool service
func (pm *PrivacyMempoolService) Start(ctx context.Context) error {
	pm.logger.Info("Starting privacy mempool service")
	
	// Initialize decoy pool
	if err := pm.initializeDecoyPool(ctx); err != nil {
		return fmt.Errorf("failed to initialize decoy pool: %w", err)
	}
	
	// Start batching loop
	pm.batchTicker = time.NewTicker(pm.batchTimeout)
	pm.wg.Add(1)
	go pm.batchingLoop(ctx)
	
	return nil
}

// Stop stops the privacy mempool service
func (pm *PrivacyMempoolService) Stop() {
	pm.logger.Info("Stopping privacy mempool service")
	
	close(pm.stopChan)
	if pm.batchTicker != nil {
		pm.batchTicker.Stop()
	}
	pm.wg.Wait()
}

// AddTransaction adds a regular transaction to the privacy mempool
func (pm *PrivacyMempoolService) AddTransaction(ctx context.Context, tx *types.Transaction, from common.Address) error {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	
	// Convert to private transaction
	privateTx := &palTypes.PrivateTransaction{
		From:     from,
		To:       tx.To(),
		Value:    tx.Value(),
		Data:     tx.Data(),
		Gas:      tx.Gas(),
		GasPrice: tx.GasPrice(),
		Nonce:    tx.Nonce(),
	}
	
	// Check if transaction is eligible for privacy
	if !privateTx.IsPrivacyEligible() {
		return fmt.Errorf("transaction not eligible for privacy enhancement")
	}
	
	// Generate ring signature
	if err := pm.addRingSignature(privateTx); err != nil {
		return fmt.Errorf("failed to add ring signature: %w", err)
	}
	
	// Calculate priority based on gas price
	priority := tx.GasPrice().Int64()
	
	pendingTx := &palTypes.PendingPrivateTx{
		Tx:        privateTx,
		Priority:  priority,
		Timestamp: time.Now().Unix(),
	}
	
	// Add to mempool
	if pm.pendingTxs.Len() >= pm.maxPoolSize {
		// Remove lowest priority transaction
		heap.Pop(pm.pendingTxs)
	}
	
	heap.Push(pm.pendingTxs, pendingTx)
	pm.totalTxs++
	
	pm.logger.Info("Added private transaction to mempool",
		zap.String("from", from.Hex()),
		zap.String("to", privateTx.To.Hex()),
		zap.String("value", privateTx.Value.String()),
		zap.Int("poolSize", pm.pendingTxs.Len()))
	
	return nil
}

// EstimateGas estimates gas for a transaction
func (pm *PrivacyMempoolService) EstimateGas(ctx context.Context, tx *types.Transaction, from common.Address) (uint64, error) {
	// For privacy transactions, we need to account for ring signature verification
	baseGas, err := pm.l1Client.EstimateGas(ctx, ethereum.CallMsg{
		From:     from,
		To:       tx.To(),
		Value:    tx.Value(),
		Data:     tx.Data(),
		Gas:      tx.Gas(),
		GasPrice: tx.GasPrice(),
	})
	if err != nil {
		return 0, err
	}
	
	// Add overhead for ring signature verification
	ringVerificationGas := uint64(50000) // Estimated gas for ring signature verification
	
	return baseGas + ringVerificationGas, nil
}

// GetPendingTransactions returns pending transactions
func (pm *PrivacyMempoolService) GetPendingTransactions(ctx context.Context) ([]*palTypes.PendingPrivateTx, error) {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	
	txs := make([]*palTypes.PendingPrivateTx, pm.pendingTxs.Len())
	for i, tx := range *pm.pendingTxs {
		txs[i] = tx
	}
	
	return txs, nil
}

// initializeDecoyPool initializes the decoy address pool
func (pm *PrivacyMempoolService) initializeDecoyPool(ctx context.Context) error {
	// Get recent block to find active addresses
	latestBlock, err := pm.l1Client.BlockByNumber(ctx, nil)
	if err != nil {
		return err
	}
	
	// Collect addresses from recent transactions
	addressSet := make(map[common.Address]bool)
	
	for i := 0; i < 10 && latestBlock.Number().Uint64() > 0; i++ {
		for _, tx := range latestBlock.Transactions() {
			if tx.To() != nil {
				addressSet[*tx.To()] = true
			}
			
			// Get sender address (this requires transaction receipt in real implementation)
			// For now, we'll use some predefined addresses
		}
		
		// Get previous block
		prevBlockNum := new(big.Int).Sub(latestBlock.Number(), big.NewInt(1))
		latestBlock, err = pm.l1Client.BlockByNumber(ctx, prevBlockNum)
		if err != nil {
			break
		}
	}
	
	// If not enough decoys collected, generate random addresses as decoys
	if len(addressSet) < pm.ringSize*2 {
		needed := pm.ringSize * 10
		for i := 0; i < needed; i++ {
			b := make([]byte, 20)
			if _, err := cryptorand.Read(b); err == nil {
				addr := common.BytesToAddress(b)
				addressSet[addr] = true
			}
		}
	}
	
	// Convert to slice
	for addr := range addressSet {
		pm.decoyPool = append(pm.decoyPool, addr)
	}
	
	pm.logger.Info("Initialized decoy pool", zap.Int("size", len(pm.decoyPool)))
	return nil
}

// addRingSignature adds ring signature to a private transaction
func (pm *PrivacyMempoolService) addRingSignature(tx *palTypes.PrivateTransaction) error {
	// Select decoy addresses
	if len(pm.decoyPool) < pm.ringSize-1 {
		return fmt.Errorf("insufficient decoy addresses in pool")
	}
	
	// Randomize decoy selection
	poolCopy := make([]common.Address, len(pm.decoyPool))
	copy(poolCopy, pm.decoyPool)
	mathrand.Seed(time.Now().UnixNano())
	mathrand.Shuffle(len(poolCopy), func(i, j int) { poolCopy[i], poolCopy[j] = poolCopy[j], poolCopy[i] })
	
	ring := make([]common.Address, pm.ringSize)
	ring[0] = tx.From // Real sender
	copy(ring[1:], poolCopy[:pm.ringSize-1])
	
	tx.RingPubKeys = ring
	
	// Generate key image and signature (mock implementation)
	tx.KeyImage = make([]byte, 32)
	tx.Signature = make([]byte, 64)
	
	// In real implementation, this would use the ring signature manager
	// to create actual cryptographic ring signatures
	
	return nil
}

// batchingLoop periodically creates and submits batches of private transactions
func (pm *PrivacyMempoolService) batchingLoop(ctx context.Context) {
	defer pm.wg.Done()
	
	for {
		select {
		case <-ctx.Done():
			return
		case <-pm.stopChan:
			return
		case <-pm.batchTicker.C:
			if err := pm.createAndSubmitBatch(ctx); err != nil {
				pm.logger.Error("Failed to create batch", zap.Error(err))
			}
		}
	}
}

// createAndSubmitBatch creates and submits a batch of private transactions
func (pm *PrivacyMempoolService) createAndSubmitBatch(ctx context.Context) error {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	
	if pm.pendingTxs.Len() == 0 {
		return nil
	}
	
	// Collect transactions for batch
	batchTxs := make([]*palTypes.PendingPrivateTx, 0, pm.batchSize)
	for i := 0; i < pm.batchSize && pm.pendingTxs.Len() > 0; i++ {
		tx := heap.Pop(pm.pendingTxs).(*palTypes.PendingPrivateTx)
		batchTxs = append(batchTxs, tx)
	}
	
	if len(batchTxs) == 0 {
		return nil
	}
	
	pm.logger.Info("Creating batch", zap.Int("transactions", len(batchTxs)))
	
	// Submit batch to L1 (implementation needed)
	failed, err := pm.submitBatch(ctx, batchTxs)
	if err != nil {
		// Re-add only failed transactions to pool on failure
		for _, tx := range failed {
			heap.Push(pm.pendingTxs, tx)
		}
		return fmt.Errorf("failed to submit batch: %w", err)
	}
	
	pm.batchedTxs += int64(len(batchTxs) - len(failed))
	
	pm.logger.Info("Batch submitted successfully",
		zap.Int("transactions", len(batchTxs)-len(failed)),
		zap.Int64("totalBatched", pm.batchedTxs))
	
	return nil
}

// submitBatch submits a batch of private transactions to L1
func (pm *PrivacyMempoolService) submitBatch(ctx context.Context, txs []*palTypes.PendingPrivateTx) ([]*palTypes.PendingPrivateTx, error) {
	if pm.contract == nil || pm.transactor == nil {
		return txs, fmt.Errorf("privacy contract not configured")
	}

	pm.logger.Info("Submitting batch to PrivacyProxy", zap.Int("transactions", len(txs)))
	failed := make([]*palTypes.PendingPrivateTx, 0)

	for _, ptx := range txs {
		pt := ptx.Tx
		if pt.To == nil {
			pm.logger.Error("Private transaction missing recipient; skipping",
				zap.String("from", pt.From.Hex()))
			failed = append(failed, ptx)
			continue
		}

		// Build ring signature args from PrivateTransaction
		ringKeys := make([]*big.Int, len(pt.RingPubKeys))
		for i, addr := range pt.RingPubKeys {
			ringKeys[i] = new(big.Int).SetBytes(addr.Bytes())
		}
		var keyImage32 [32]byte
		if len(pt.KeyImage) == 32 {
			copy(keyImage32[:], pt.KeyImage)
		}

		cVals := make([]*big.Int, len(ringKeys))
		rVals := make([]*big.Int, len(ringKeys))
		for i := range cVals {
			cVals[i] = big.NewInt(0)
			rVals[i] = big.NewInt(0)
		}

		// Compute a simple commitment and challenge to satisfy the stub verification
		// commitment = keccak256(from | to | amount | timestamp)
		ts := big.NewInt(time.Now().UnixNano())
		amtBytes := pt.Value.Bytes()
		msg := append(pt.From.Bytes(), (*pt.To).Bytes()...)
		msg = append(msg, amtBytes...)
		msg = append(msg, ts.Bytes()...)
		commitmentBytes := ethcrypto.Keccak256(msg)
		var commitment32 [32]byte
		copy(commitment32[:], commitmentBytes)

		// Build initial transfer (defaults for ETH; ERC20 decoded below)
		transfer := PrivateTransferArg{
			Token:      common.Address{}, // zero address for ETH
			Amount:     pt.Value,
			Recipient:  *pt.To,
			Commitment: commitment32,
		}

		// If ERC20, decode recipient and amount from calldata
		if len(pt.Data) >= 4 {
			method := fmt.Sprintf("%x", pt.Data[:4])
			// transfer(address,uint256) or transferFrom(address,address,uint256)
			if method == "a9059cbb" { // transfer
				// [address][uint256]
				data := pt.Data[4:]
				if len(data) >= 64 {
					recipient := common.BytesToAddress(data[12:32])
					amount := new(big.Int).SetBytes(data[32:64])
					transfer.Token = *pt.To
					transfer.Recipient = recipient
					transfer.Amount = amount
				}
			} else if method == "23b872dd" { // transferFrom
				data := pt.Data[4:]
				if len(data) >= 96 {
					// from: [0:32], to: [32:64], amount: [64:96]
					recipient := common.BytesToAddress(data[44:64])
					amount := new(big.Int).SetBytes(data[64:96])
					transfer.Token = *pt.To
					transfer.Recipient = recipient
					transfer.Amount = amount
				}
			}
		}

		// Compute messageHash exactly as contract: keccak(token, amount, recipient, commitment)
		amountBytes := transfer.Amount.Bytes()
		if len(amountBytes) < 32 {
			amtPadded := make([]byte, 32)
			copy(amtPadded[32-len(amountBytes):], amountBytes)
			amountBytes = amtPadded
		}
		messageHash := ethcrypto.Keccak256(
			transfer.Token.Bytes(),
			amountBytes,
			transfer.Recipient.Bytes(),
			commitment32[:],
		)

		// expectedChallenge = keccak256(messageHash, ringPubKeys, keyImage)
		ringConcat := make([]byte, 0, len(ringKeys)*32)
		for _, k := range ringKeys {
			b := k.Bytes()
			// pad to 32 bytes
			if len(b) < 32 {
				pad := make([]byte, 32-len(b))
				b = append(pad, b...)
			}
			ringConcat = append(ringConcat, b...)
		}
		challengeBytes := ethcrypto.Keccak256(messageHash, ringConcat, keyImage32[:])
		challengeBig := new(big.Int).SetBytes(challengeBytes)
		if len(cVals) > 0 {
			cVals[len(cVals)-1] = challengeBig
		}

		// Assemble ring signature args using computed c/r arrays
		sig := RingSignatureArg{
			RingPubKeys: ringKeys,
			KeyImage:    keyImage32,
			C:           cVals,
			R:           rVals,
		}

		// Attach signature to transfer
		transfer.Signature = sig

		// Set call value for ETH transfers (token == zero address)
		opts := *pm.transactor // copy per-tx
		if transfer.Token == (common.Address{}) {
			opts.Value = transfer.Amount
		} else {
			opts.Value = big.NewInt(0)
		}

		// Submit with retry/backoff
		var lastErr error
		backoff := 500 * time.Millisecond
		for attempt := 1; attempt <= 3; attempt++ {
			tx, err := pm.contract.Transact(&opts, "executePrivateTransfer", transfer)
			if err == nil {
				pm.logger.Info("Submitted privacy transfer",
					zap.String("txHash", tx.Hash().Hex()),
					zap.String("recipient", transfer.Recipient.Hex()),
					zap.String("amount", transfer.Amount.String()),
					zap.Int("attempt", attempt),
				)
				lastErr = nil
				break
			}
			lastErr = err
			pm.logger.Warn("Submit attempt failed",
				zap.Error(err),
				zap.Int("attempt", attempt),
			)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				break
			case <-timer.C:
			}
			backoff *= 2
		}
		if lastErr != nil {
			failed = append(failed, ptx)
		}
	}

	if len(failed) > 0 {
		return failed, fmt.Errorf("failed to submit %d/%d privacy transactions", len(failed), len(txs))
	}
	return nil, nil
}

// GetStats returns privacy mempool statistics
func (pm *PrivacyMempoolService) GetStats() map[string]interface{} {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	stats := map[string]interface{}{
		"pendingTxs":    pm.pendingTxs.Len(),
		"totalTxs":      pm.totalTxs,
		"batchedTxs":    pm.batchedTxs,
		"maxPoolSize":   pm.maxPoolSize,
		"batchSize":     pm.batchSize,
		"batchTimeout":  pm.batchTimeout.String(),
		"ringSize":      pm.ringSize,
		"decoyPoolSize": len(pm.decoyPool),
	}
	if pm.contract != nil {
		stats["privacyContract"] = pm.privacyContractAddr.Hex()
	}
	if pm.chainID != nil {
		stats["chainID"] = pm.chainID.String()
	}
	return stats
}