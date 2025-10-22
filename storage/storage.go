package storage

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/util"
	"github.com/nnlgsakib/pal/types"
)

// Storage interface defines the storage operations
type Storage interface {
	// UserOp operations
	StorePendingUserOp(op *types.PendingUserOp) error
	GetPendingUserOp(hash common.Hash) (*types.PendingUserOp, error)
	RemovePendingUserOp(hash common.Hash) error
	ListPendingUserOps() ([]*types.PendingUserOp, error)

	// Key image operations
	MarkKeyImageSpent(keyImage [32]byte) error
	IsKeyImageSpent(keyImage [32]byte) (bool, error)
	
	// Decoy pool operations
	SaveDecoyPool(id string, pool *types.DecoyPool) error
	GetDecoyPool(id string) (*types.DecoyPool, error)
	GetAllDecoyPools() (map[string]*types.DecoyPool, error)
	UpdateDecoyPool(pool *types.DecoyPool) error
	
	// Nonce operations
	SetNonce(address common.Address, nonce uint64) error
	GetNonce(address common.Address) (uint64, error)
	
	// General operations
	Close() error
}

// DecoyPool represents a pool of decoy addresses for ring signatures
type DecoyPool struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Addresses   []common.Address `json:"addresses"`
	CreatedAt   time.Time        `json:"createdAt"`
	UpdatedAt   time.Time        `json:"updatedAt"`
	Active      bool             `json:"active"`
	MinRingSize int              `json:"minRingSize"`
	MaxRingSize int              `json:"maxRingSize"`
}

// LevelDBStorage implements Storage using LevelDB
type LevelDBStorage struct {
	db *leveldb.DB
}

// Storage key prefixes
const (
	PrefixPendingUserOp = "pending_userop:"
	PrefixKeyImage      = "key_image:"
	PrefixDecoyPool     = "decoy_pool:"
	PrefixNonce         = "nonce:"
)

// NewLevelDBStorage creates a new LevelDB storage instance
func NewLevelDBStorage(dbPath string) (*LevelDBStorage, error) {
	db, err := leveldb.OpenFile(dbPath, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to open LevelDB: %w", err)
	}

	storage := &LevelDBStorage{
		db: db,
	}

	return storage, nil
}

// Close closes the database connection
func (s *LevelDBStorage) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

// StorePendingUserOp stores a pending UserOperation
func (s *LevelDBStorage) StorePendingUserOp(op *types.PendingUserOp) error {
	hash := op.UserOp.Hash()
	key := PrefixPendingUserOp + hash.Hex()
	
	data, err := json.Marshal(op)
	if err != nil {
		return fmt.Errorf("failed to marshal pending UserOp: %w", err)
	}
	
	if err := s.db.Put([]byte(key), data, nil); err != nil {
		return fmt.Errorf("failed to store pending UserOp: %w", err)
	}
	
	return nil
}

// GetPendingUserOp retrieves a pending UserOperation
func (s *LevelDBStorage) GetPendingUserOp(hash common.Hash) (*types.PendingUserOp, error) {
	key := PrefixPendingUserOp + hash.Hex()
	
	data, err := s.db.Get([]byte(key), nil)
	if err != nil {
		if err == leveldb.ErrNotFound {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to get pending UserOp: %w", err)
	}
	
	var op types.PendingUserOp
	if err := json.Unmarshal(data, &op); err != nil {
		return nil, fmt.Errorf("failed to unmarshal pending UserOp: %w", err)
	}
	
	return &op, nil
}

// RemovePendingUserOp removes a pending UserOperation
func (s *LevelDBStorage) RemovePendingUserOp(hash common.Hash) error {
	key := PrefixPendingUserOp + hash.Hex()
	
	if err := s.db.Delete([]byte(key), nil); err != nil {
		return fmt.Errorf("failed to remove pending UserOp: %w", err)
	}
	
	return nil
}

// ListPendingUserOps lists all pending UserOperations
func (s *LevelDBStorage) ListPendingUserOps() ([]*types.PendingUserOp, error) {
	var ops []*types.PendingUserOp
	
	iter := s.db.NewIterator(util.BytesPrefix([]byte(PrefixPendingUserOp)), nil)
	defer iter.Release()
	
	for iter.Next() {
		var op types.PendingUserOp
		if err := json.Unmarshal(iter.Value(), &op); err != nil {
			continue
		}
		ops = append(ops, &op)
	}
	
	if err := iter.Error(); err != nil {
		return nil, fmt.Errorf("iterator error: %w", err)
	}
	
	return ops, nil
}

// MarkKeyImageSpent marks a key image as spent
func (s *LevelDBStorage) MarkKeyImageSpent(keyImage [32]byte) error {
	key := PrefixKeyImage + common.Bytes2Hex(keyImage[:])
	
	data := map[string]interface{}{
		"spent":     true,
		"timestamp": time.Now().Unix(),
	}
	
	jsonData, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("failed to marshal key image data: %w", err)
	}
	
	if err := s.db.Put([]byte(key), jsonData, nil); err != nil {
		return fmt.Errorf("failed to mark key image as spent: %w", err)
	}

	return nil
}

// IsKeyImageSpent checks if a key image has been spent
func (s *LevelDBStorage) IsKeyImageSpent(keyImage [32]byte) (bool, error) {
	key := PrefixKeyImage + common.Bytes2Hex(keyImage[:])
	
	_, err := s.db.Get([]byte(key), nil)
	if err != nil {
		if err == leveldb.ErrNotFound {
			return false, nil
		}
		return false, fmt.Errorf("failed to check key image: %w", err)
	}
	
	return true, nil
}

// SaveDecoyPool saves a decoy pool with the given ID
func (s *LevelDBStorage) SaveDecoyPool(id string, pool *types.DecoyPool) error {
	pool.ID = id
	return s.StoreDecoyPool(pool)
}

// GetAllDecoyPools retrieves all decoy pools as a map
func (s *LevelDBStorage) GetAllDecoyPools() (map[string]*types.DecoyPool, error) {
	pools, err := s.ListDecoyPools()
	if err != nil {
		return nil, err
	}
	
	result := make(map[string]*types.DecoyPool)
	for _, pool := range pools {
		result[pool.ID] = pool
	}
	
	return result, nil
}

// StoreDecoyPool stores a decoy pool
func (s *LevelDBStorage) StoreDecoyPool(pool *types.DecoyPool) error {
	key := PrefixDecoyPool + pool.ID
	
	pool.UpdatedAt = time.Now().Unix()
	if pool.CreatedAt == 0 {
		pool.CreatedAt = pool.UpdatedAt
	}
	
	data, err := json.Marshal(pool)
	if err != nil {
		return fmt.Errorf("failed to marshal decoy pool: %w", err)
	}
	
	if err := s.db.Put([]byte(key), data, nil); err != nil {
		return fmt.Errorf("failed to store decoy pool: %w", err)
	}
	
	return nil
}

// GetDecoyPool retrieves a decoy pool
func (s *LevelDBStorage) GetDecoyPool(id string) (*types.DecoyPool, error) {
	key := PrefixDecoyPool + id
	
	data, err := s.db.Get([]byte(key), nil)
	if err != nil {
		if err == leveldb.ErrNotFound {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to get decoy pool: %w", err)
	}
	
	var pool types.DecoyPool
	if err := json.Unmarshal(data, &pool); err != nil {
		return nil, fmt.Errorf("failed to unmarshal decoy pool: %w", err)
	}
	
	return &pool, nil
}

// ListDecoyPools lists all decoy pools
func (s *LevelDBStorage) ListDecoyPools() ([]*types.DecoyPool, error) {
	var pools []*types.DecoyPool
	
	iter := s.db.NewIterator(util.BytesPrefix([]byte(PrefixDecoyPool)), nil)
	defer iter.Release()
	
	for iter.Next() {
		var pool types.DecoyPool
		if err := json.Unmarshal(iter.Value(), &pool); err != nil {
			continue
		}
		pools = append(pools, &pool)
	}
	
	if err := iter.Error(); err != nil {
		return nil, fmt.Errorf("iterator error: %w", err)
	}
	
	return pools, nil
}

// UpdateDecoyPool updates an existing decoy pool
func (s *LevelDBStorage) UpdateDecoyPool(pool *types.DecoyPool) error {
	// Check if pool exists
	existing, err := s.GetDecoyPool(pool.ID)
	if err != nil {
		return fmt.Errorf("failed to check existing pool: %w", err)
	}
	if existing == nil {
		return fmt.Errorf("decoy pool not found: %s", pool.ID)
	}
	
	// Preserve creation time
	pool.CreatedAt = existing.CreatedAt
	
	return s.StoreDecoyPool(pool)
}

// SetNonce sets the nonce for an address
func (s *LevelDBStorage) SetNonce(address common.Address, nonce uint64) error {
	key := PrefixNonce + address.Hex()
	
	data := map[string]interface{}{
		"nonce":     nonce,
		"timestamp": time.Now().Unix(),
	}
	
	jsonData, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("failed to marshal nonce data: %w", err)
	}
	
	if err := s.db.Put([]byte(key), jsonData, nil); err != nil {
		return fmt.Errorf("failed to set nonce: %w", err)
	}
	
	return nil
}

// GetNonce gets the nonce for an address
func (s *LevelDBStorage) GetNonce(address common.Address) (uint64, error) {
	key := PrefixNonce + address.Hex()
	
	data, err := s.db.Get([]byte(key), nil)
	if err != nil {
		if err == leveldb.ErrNotFound {
			return 0, nil // Default nonce is 0
		}
		return 0, fmt.Errorf("failed to get nonce: %w", err)
	}
	
	var nonceData map[string]interface{}
	if err := json.Unmarshal(data, &nonceData); err != nil {
		return 0, fmt.Errorf("failed to unmarshal nonce data: %w", err)
	}
	
	nonce, ok := nonceData["nonce"].(float64)
	if !ok {
		return 0, fmt.Errorf("invalid nonce data type")
	}
	
	return uint64(nonce), nil
}

// GetStats returns storage statistics
func (s *LevelDBStorage) GetStats() (map[string]interface{}, error) {
	stats := make(map[string]interface{})
	
	// Count pending UserOps
	pendingOps, err := s.ListPendingUserOps()
	if err != nil {
		return nil, fmt.Errorf("failed to count pending UserOps: %w", err)
	}
	stats["pendingUserOps"] = len(pendingOps)
	
	// Count decoy pools
	decoyPools, err := s.ListDecoyPools()
	if err != nil {
		return nil, fmt.Errorf("failed to count decoy pools: %w", err)
	}
	stats["decoyPools"] = len(decoyPools)
	
	// Count spent key images
	spentKeyImages := 0
	iter := s.db.NewIterator(util.BytesPrefix([]byte(PrefixKeyImage)), nil)
	for iter.Next() {
		spentKeyImages++
	}
	iter.Release()
	stats["spentKeyImages"] = spentKeyImages
	
	// Count nonces
	nonces := 0
	iter = s.db.NewIterator(util.BytesPrefix([]byte(PrefixNonce)), nil)
	for iter.Next() {
		nonces++
	}
	iter.Release()
	stats["nonces"] = nonces
	
	return stats, nil
}

// Cleanup removes old data based on retention policies
func (s *LevelDBStorage) Cleanup(maxAge time.Duration) error {
	cutoff := time.Now().Add(-maxAge).Unix()
	
	// Clean up old pending UserOps
	pendingOps, err := s.ListPendingUserOps()
	if err != nil {
		return fmt.Errorf("failed to list pending UserOps for cleanup: %w", err)
	}
	
	cleaned := 0
	for _, op := range pendingOps {
		if op.Timestamp < cutoff {
			hash := op.UserOp.Hash()
			if err := s.RemovePendingUserOp(hash); err != nil {
				continue
			} else {
				cleaned++
			}
		}
	}
	
	return nil
}