package mempool

import (
	"context"
	"container/heap"
	"encoding/json"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethclient"
	"go.uber.org/zap"

	"github.com/nnlgsakib/pal/crypto"
	"github.com/nnlgsakib/pal/storage"
	"github.com/nnlgsakib/pal/types"
)

// MempoolService implements the mempool functionality
type MempoolService struct {
	storage       storage.Storage
	l1Client      *ethclient.Client
	ringManager   *crypto.RingSignatureManager
	logger        *zap.Logger
	
	// Mempool state
	pendingOps    *PriorityQueue
	mu            sync.RWMutex
	
	// Configuration
	maxPoolSize   int
	bundleSize    int
	bundleTimeout time.Duration
	
	// Bundling
	bundleTicker  *time.Ticker
	stopChan      chan struct{}
	wg            sync.WaitGroup
	
	// Metrics
	totalOps      int64
	bundledOps    int64
}

// PendingUserOp represents a UserOp in the mempool
type PendingUserOp struct {
	UserOp    *types.UserOperation `json:"userOp"`
	Hash      common.Hash          `json:"hash"`
	Priority  int64                `json:"priority"`
	Timestamp time.Time            `json:"timestamp"`
	Index     int                  `json:"-"` // For heap interface
}

// PriorityQueue implements a priority queue for UserOps
type PriorityQueue []*PendingUserOp

func (pq PriorityQueue) Len() int { return len(pq) }

func (pq PriorityQueue) Less(i, j int) bool {
	// Higher priority first, then older timestamp
	if pq[i].Priority != pq[j].Priority {
		return pq[i].Priority > pq[j].Priority
	}
	return pq[i].Timestamp.Before(pq[j].Timestamp)
}

func (pq PriorityQueue) Swap(i, j int) {
	pq[i], pq[j] = pq[j], pq[i]
	pq[i].Index = i
	pq[j].Index = j
}

func (pq *PriorityQueue) Push(x interface{}) {
	n := len(*pq)
	item := x.(*PendingUserOp)
	item.Index = n
	*pq = append(*pq, item)
}

func (pq *PriorityQueue) Pop() interface{} {
	old := *pq
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.Index = -1
	*pq = old[0 : n-1]
	return item
}

// NewMempoolService creates a new mempool service
func NewMempoolService(
	storage storage.Storage,
	l1Client *ethclient.Client,
	ringManager *crypto.RingSignatureManager,
	logger *zap.Logger,
) *MempoolService {
	pq := &PriorityQueue{}
	heap.Init(pq)
	
	return &MempoolService{
		storage:       storage,
		l1Client:      l1Client,
		ringManager:   ringManager,
		logger:        logger,
		pendingOps:    pq,
		maxPoolSize:   1000,
		bundleSize:    10,
		bundleTimeout: 5 * time.Second,
		stopChan:      make(chan struct{}),
	}
}

// Start starts the mempool service
func (m *MempoolService) Start(ctx context.Context) error {
	m.logger.Info("Starting mempool service")
	
	// Start bundling ticker
	m.bundleTicker = time.NewTicker(m.bundleTimeout)
	
	// Start bundling goroutine
	m.wg.Add(1)
	go m.bundlingLoop(ctx)
	
	return nil
}

// Stop stops the mempool service
func (m *MempoolService) Stop(ctx context.Context) error {
	m.logger.Info("Stopping mempool service")
	
	close(m.stopChan)
	if m.bundleTicker != nil {
		m.bundleTicker.Stop()
	}
	
	m.wg.Wait()
	return nil
}

// AddUserOp adds a UserOperation to the mempool
func (m *MempoolService) AddUserOp(ctx context.Context, userOpData interface{}) error {
	// Parse UserOperation
	userOp, err := m.parseUserOperation(userOpData)
	if err != nil {
		return fmt.Errorf("failed to parse UserOperation: %w", err)
	}
	
	// Validate UserOperation
	if err := m.validateUserOperation(ctx, userOp); err != nil {
		return fmt.Errorf("UserOperation validation failed: %w", err)
	}
	
	// Calculate hash
	hash := userOp.Hash()
	
	// Check if already exists
	if m.hasUserOp(hash) {
		return fmt.Errorf("UserOperation already exists")
	}
	
	// Calculate priority (based on gas price)
	priority := userOp.MaxPriorityFeePerGas.Int64()
	
	// Create pending UserOp
	pendingOp := &types.PendingUserOp{
		UserOp:    userOp,
		Priority:  big.NewInt(priority),
		Timestamp: time.Now().Unix(),
	}
	
	// Add to mempool
	m.mu.Lock()
	defer m.mu.Unlock()
	
	// Check pool size limit
	if m.pendingOps.Len() >= m.maxPoolSize {
		// Remove lowest priority operation
		if m.pendingOps.Len() > 0 {
			lowest := heap.Pop(m.pendingOps).(*PendingUserOp)
			m.logger.Debug("Removed lowest priority UserOp", 
				zap.String("hash", lowest.Hash.Hex()))
		}
	}
	
	// Add new operation
	heap.Push(m.pendingOps, pendingOp)
	m.totalOps++
	
	// Store in persistent storage
	if err := m.storage.StorePendingUserOp(pendingOp); err != nil {
		m.logger.Error("Failed to store pending UserOp", zap.Error(err))
	}
	
	m.logger.Info("Added UserOperation to mempool", 
		zap.String("hash", hash.Hex()),
		zap.Int64("priority", priority),
		zap.Int("poolSize", m.pendingOps.Len()))
	
	return nil
}

// GetPendingUserOps returns pending UserOperations
func (m *MempoolService) GetPendingUserOps(ctx context.Context) ([]interface{}, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	result := make([]interface{}, 0, m.pendingOps.Len())
	for _, pendingOp := range *m.pendingOps {
		result = append(result, pendingOp.UserOp)
	}
	
	return result, nil
}

// EstimateUserOpGas estimates gas for a UserOperation
func (m *MempoolService) EstimateUserOpGas(ctx context.Context, userOpData interface{}) (map[string]interface{}, error) {
	userOp, err := m.parseUserOperation(userOpData)
	if err != nil {
		return nil, fmt.Errorf("failed to parse UserOperation: %w", err)
	}
	
	// Estimate gas (simplified)
	estimate := map[string]interface{}{
		"preVerificationGas":   "0x5208",     // 21000
		"verificationGasLimit": "0xF4240",    // 1000000
		"callGasLimit":         "0x1E8480",   // 2000000
	}
	
	m.logger.Debug("Estimated UserOp gas", 
		zap.String("sender", userOp.Sender.Hex()),
		zap.Any("estimate", estimate))
	
	return estimate, nil
}

// bundlingLoop runs the periodic bundling process
func (m *MempoolService) bundlingLoop(ctx context.Context) {
	defer m.wg.Done()
	
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.stopChan:
			return
		case <-m.bundleTicker.C:
			if err := m.createAndSubmitBundle(ctx); err != nil {
				m.logger.Error("Failed to create bundle", zap.Error(err))
			}
		}
	}
}

// createAndSubmitBundle creates and submits a bundle of UserOperations
func (m *MempoolService) createAndSubmitBundle(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	
	if m.pendingOps.Len() == 0 {
		return nil // No operations to bundle
	}
	
	// Collect operations for bundle
	bundleOps := make([]*PendingUserOp, 0, m.bundleSize)
	for i := 0; i < m.bundleSize && m.pendingOps.Len() > 0; i++ {
		op := heap.Pop(m.pendingOps).(*PendingUserOp)
		bundleOps = append(bundleOps, op)
	}
	
	if len(bundleOps) == 0 {
		return nil
	}
	
	m.logger.Info("Creating bundle", 
		zap.Int("operations", len(bundleOps)))
	
	// Submit bundle to L1
	if err := m.submitBundle(ctx, bundleOps); err != nil {
		// Re-add operations to pool on failure
		for _, op := range bundleOps {
			heap.Push(m.pendingOps, op)
		}
		return fmt.Errorf("failed to submit bundle: %w", err)
	}
	
	// Remove from persistent storage
	for _, op := range bundleOps {
		if err := m.storage.RemovePendingUserOp(op.Hash); err != nil {
			m.logger.Error("Failed to remove pending UserOp from storage", 
				zap.Error(err), zap.String("hash", op.Hash.Hex()))
		}
	}
	
	m.bundledOps += int64(len(bundleOps))
	
	m.logger.Info("Bundle submitted successfully", 
		zap.Int("operations", len(bundleOps)),
		zap.Int64("totalBundled", m.bundledOps))
	
	return nil
}

// submitBundle submits a bundle of UserOperations to L1
func (m *MempoolService) submitBundle(ctx context.Context, ops []*PendingUserOp) error {
	// Convert to UserOperation array
	userOps := make([]types.UserOperation, len(ops))
	for i, op := range ops {
		userOps[i] = *op.UserOp
	}
	
	// This would call the EntryPoint contract's handleOps function
	// For now, we'll simulate the submission
	m.logger.Info("Simulating bundle submission to L1", 
		zap.Int("operations", len(userOps)))
	
	// In a real implementation, you would:
	// 1. Create a transaction calling EntryPoint.handleOps()
	// 2. Sign the transaction with the bundler's private key
	// 3. Submit to L1
	// 4. Wait for confirmation
	
	return nil
}

// parseUserOperation parses a UserOperation from interface{}
func (m *MempoolService) parseUserOperation(data interface{}) (*types.UserOperation, error) {
	// Convert to JSON and back to parse the structure
	jsonData, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	
	var userOp types.UserOperation
	if err := json.Unmarshal(jsonData, &userOp); err != nil {
		return nil, err
	}
	
	return &userOp, nil
}

// validateUserOperation validates a UserOperation
func (m *MempoolService) validateUserOperation(ctx context.Context, userOp *types.UserOperation) error {
	// Basic validation
	if userOp.Sender == (common.Address{}) {
		return fmt.Errorf("invalid sender")
	}
	
	if len(userOp.RingPubKeys) < 5 {
		return fmt.Errorf("insufficient ring size")
	}
	
	if len(userOp.KeyImage) == 0 {
		return fmt.Errorf("invalid key image")
	}
	
	// Convert []byte to [32]byte for storage interface
	var keyImageArray [32]byte
	copy(keyImageArray[:], userOp.KeyImage)
	
	// Check if key image has been used
	spent, err := m.storage.IsKeyImageSpent(keyImageArray)
	if err != nil {
		return fmt.Errorf("failed to check key image: %w", err)
	}
	if spent {
		return fmt.Errorf("key image already spent")
	}
	
	// Verify ring signature
	message := userOp.Hash().Bytes()
	if !m.ringManager.VerifyRingSignature(
		userOp.Signature,
		message,
		userOp.RingPubKeys,
		userOp.KeyImage[:],
	) {
		return fmt.Errorf("invalid ring signature")
	}
	
	return nil
}

// hasUserOp checks if a UserOperation already exists in the mempool
func (m *MempoolService) hasUserOp(hash common.Hash) bool {
	for _, op := range *m.pendingOps {
		if op.Hash == hash {
			return true
		}
	}
	return false
}

// GetStats returns mempool statistics
func (m *MempoolService) GetStats() map[string]interface{} {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	return map[string]interface{}{
		"pendingOps":   m.pendingOps.Len(),
		"totalOps":     m.totalOps,
		"bundledOps":   m.bundledOps,
		"maxPoolSize":  m.maxPoolSize,
		"bundleSize":   m.bundleSize,
		"bundleTimeout": m.bundleTimeout.String(),
	}
}

// SetBundleSize sets the bundle size
func (m *MempoolService) SetBundleSize(size int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bundleSize = size
}

// SetBundleTimeout sets the bundle timeout
func (m *MempoolService) SetBundleTimeout(timeout time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bundleTimeout = timeout
	
	if m.bundleTicker != nil {
		m.bundleTicker.Stop()
		m.bundleTicker = time.NewTicker(timeout)
	}
}

// SetMaxPoolSize sets the maximum pool size
func (m *MempoolService) SetMaxPoolSize(size int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maxPoolSize = size
}