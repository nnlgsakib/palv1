package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"
	"go.uber.org/zap"

	"github.com/nnlgsakib/pal/mempool"
	palTypes "github.com/nnlgsakib/pal/types"
)

// RPCRequest represents a JSON-RPC request
type RPCRequest struct {
	ID      interface{}   `json:"id"`
	Method  string        `json:"method"`
	Params  []interface{} `json:"params"`
	JSONRPC string        `json:"jsonrpc"`
}

// RPCResponse represents a JSON-RPC response
type RPCResponse struct {
	ID      interface{} `json:"id"`
	Result  interface{} `json:"result,omitempty"`
	Error   *RPCError   `json:"error,omitempty"`
	JSONRPC string      `json:"jsonrpc"`
}

// RPCError represents a JSON-RPC error
type RPCError struct {
	Code    int         `json:"code"`
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
}

// PrivacyRPCProxy handles RPC requests with transparent privacy enhancement
type PrivacyRPCProxy struct {
	l1Client       *ethclient.Client
	l1RPC          *rpc.Client
	privacyMempool *mempool.PrivacyMempoolService
	logger         *zap.Logger
	server         *http.Server
	mu             sync.RWMutex
}

// TransactionRequest represents an eth_sendTransaction request
type TransactionRequest struct {
	From     common.Address  `json:"from"`
	To       *common.Address `json:"to"`
	Value    *hexutil.Big    `json:"value"`
	Data     *hexutil.Bytes  `json:"data"`
	Gas      *hexutil.Uint64 `json:"gas"`
	GasPrice *hexutil.Big    `json:"gasPrice"`
	Nonce    *hexutil.Uint64 `json:"nonce"`
}

// NewPrivacyRPCProxy creates a new privacy RPC proxy
func NewPrivacyRPCProxy(
	l1URL string,
	privacyMempool *mempool.PrivacyMempoolService,
	logger *zap.Logger,
) (*PrivacyRPCProxy, error) {
	// Connect to L1
	l1Client, err := ethclient.Dial(l1URL)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to L1: %w", err)
	}

	l1RPC, err := rpc.Dial(l1URL)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to L1 RPC: %w", err)
	}

	proxy := &PrivacyRPCProxy{
		l1Client:       l1Client,
		l1RPC:          l1RPC,
		privacyMempool: privacyMempool,
		logger:         logger,
	}

	return proxy, nil
}

// HandleRequest processes a JSON-RPC request with privacy enhancement
func (p *PrivacyRPCProxy) HandleRequest(ctx context.Context, req *RPCRequest) *RPCResponse {
	return p.processRequest(req)
}

// Start starts the privacy RPC proxy server
func (p *PrivacyRPCProxy) Start(port int) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", p.handleRPC)
	mux.HandleFunc("/health", p.handleHealth)

	p.server = &http.Server{
		Addr:         fmt.Sprintf(":%d", port),
		Handler:      mux,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
	}

	p.logger.Info("Starting privacy RPC proxy", zap.Int("port", port))
	return p.server.ListenAndServe()
}

// Stop stops the RPC proxy server
func (p *PrivacyRPCProxy) Stop(ctx context.Context) error {
	if p.server != nil {
		return p.server.Shutdown(ctx)
	}
	return nil
}

// handleRPC handles incoming RPC requests
func (p *PrivacyRPCProxy) handleRPC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		p.sendError(w, nil, -32700, "Parse error", nil)
		return
	}

	// Handle both single requests and batch requests
	if bytes.HasPrefix(bytes.TrimSpace(body), []byte("[")) {
		p.handleBatchRPC(w, body)
	} else {
		p.handleSingleRPC(w, body)
	}
}

// handleSingleRPC handles a single RPC request
func (p *PrivacyRPCProxy) handleSingleRPC(w http.ResponseWriter, body []byte) {
	var req RPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		p.sendError(w, nil, -32700, "Parse error", nil)
		return
	}

	response := p.processRequest(&req)
	p.sendResponse(w, response)
}

// handleBatchRPC handles batch RPC requests
func (p *PrivacyRPCProxy) handleBatchRPC(w http.ResponseWriter, body []byte) {
	var requests []RPCRequest
	if err := json.Unmarshal(body, &requests); err != nil {
		p.sendError(w, nil, -32700, "Parse error", nil)
		return
	}

	responses := make([]RPCResponse, len(requests))
	for i, req := range requests {
		responses[i] = *p.processRequest(&req)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(responses)
}

// processRequest processes a single RPC request
func (p *PrivacyRPCProxy) processRequest(req *RPCRequest) *RPCResponse {
	ctx := context.Background()

	// Custom PAL methods
	if req.Method == "pal_getMempoolStats" || req.Method == "pal_getPrivacyMempoolStats" {
		stats := p.privacyMempool.GetStats()
		b, _ := json.Marshal(stats)
		return &RPCResponse{
			ID:      req.ID,
			Result:  json.RawMessage(b),
			JSONRPC: "2.0",
		}
	}

	// Check if this is a transaction method that needs privacy enhancement
	if p.shouldInterceptForPrivacy(req.Method) {
		return p.handlePrivacyTransaction(ctx, req)
	}

	// For all other methods, proxy to L1
	return p.proxyToL1(ctx, req)
}

// shouldInterceptForPrivacy checks if a method should be intercepted for privacy
func (p *PrivacyRPCProxy) shouldInterceptForPrivacy(method string) bool {
	switch method {
	case "eth_sendTransaction":
		return true
	case "eth_sendRawTransaction":
		return true
	case "eth_estimateGas":
		return true // Need to estimate with privacy overhead
	default:
		return false
	}
}

// handlePrivacyTransaction handles transaction methods with privacy enhancement
func (p *PrivacyRPCProxy) handlePrivacyTransaction(ctx context.Context, req *RPCRequest) *RPCResponse {
	switch req.Method {
	case "eth_sendTransaction":
		return p.handleSendTransaction(ctx, req)
	case "eth_sendRawTransaction":
		return p.handleSendRawTransaction(ctx, req)
	case "eth_estimateGas":
		return p.handleEstimateGas(ctx, req)
	default:
		return &RPCResponse{
			ID:      req.ID,
			Error:   &RPCError{Code: -32601, Message: "Method not found"},
			JSONRPC: "2.0",
		}
	}
}

// handleSendTransaction handles eth_sendTransaction with privacy
func (p *PrivacyRPCProxy) handleSendTransaction(ctx context.Context, req *RPCRequest) *RPCResponse {
	if len(req.Params) == 0 {
		return &RPCResponse{
			ID:      req.ID,
			Error:   &RPCError{Code: -32602, Message: "Invalid params"},
			JSONRPC: "2.0",
		}
	}

	// Parse transaction request
	var txReq TransactionRequest
	paramBytes, err := json.Marshal(req.Params[0])
	if err != nil {
		return &RPCResponse{
			ID:      req.ID,
			Error:   &RPCError{Code: -32602, Message: "Invalid transaction params"},
			JSONRPC: "2.0",
		}
	}

	if err := json.Unmarshal(paramBytes, &txReq); err != nil {
		return &RPCResponse{
			ID:      req.ID,
			Error:   &RPCError{Code: -32602, Message: "Invalid transaction format"},
			JSONRPC: "2.0",
		}
	}

	// Convert to standard transaction
	tx, err := p.convertToTransaction(&txReq)
	if err != nil {
		return &RPCResponse{
			ID:      req.ID,
			Error:   &RPCError{Code: -32602, Message: fmt.Sprintf("Transaction conversion failed: %v", err)},
			JSONRPC: "2.0",
		}
	}

	// Check if transaction is eligible for privacy
	privateTx := &palTypes.PrivateTransaction{
		From:     txReq.From,
		To:       tx.To(),
		Value:    tx.Value(),
		Data:     tx.Data(),
		Gas:      tx.Gas(),
		GasPrice: tx.GasPrice(),
		Nonce:    tx.Nonce(),
	}

	if !privateTx.IsPrivacyEligible() {
		// Not eligible for privacy, proxy to L1 directly
		p.logger.Info("Transaction not eligible for privacy, proxying to L1",
			zap.String("from", txReq.From.Hex()),
			zap.String("method", req.Method))
		return p.proxyToL1(ctx, req)
	}

	// Add to privacy mempool
	if err := p.privacyMempool.AddTransaction(ctx, tx, txReq.From); err != nil {
		p.logger.Error("Failed to add transaction to privacy mempool", zap.Error(err))
		return &RPCResponse{
			ID:      req.ID,
			Error:   &RPCError{Code: -32000, Message: fmt.Sprintf("Privacy mempool error: %v", err)},
			JSONRPC: "2.0",
		}
	}

	// Return transaction hash (in real implementation, this would be the privacy transaction hash)
	txHash := tx.Hash()

	p.logger.Info("Transaction added to privacy mempool",
		zap.String("from", txReq.From.Hex()),
		zap.String("hash", txHash.Hex()),
		zap.String("value", tx.Value().String()))

	return &RPCResponse{
		ID:      req.ID,
		Result:  txHash.Hex(),
		JSONRPC: "2.0",
	}
}

// handleSendRawTransaction handles eth_sendRawTransaction with privacy
func (p *PrivacyRPCProxy) handleSendRawTransaction(ctx context.Context, req *RPCRequest) *RPCResponse {
	if len(req.Params) == 0 {
		return &RPCResponse{
			ID:      req.ID,
			Error:   &RPCError{Code: -32602, Message: "Invalid params"},
			JSONRPC: "2.0",
		}
	}

	// Parse raw transaction
	rawTxHex, ok := req.Params[0].(string)
	if !ok {
		return &RPCResponse{
			ID:      req.ID,
			Error:   &RPCError{Code: -32602, Message: "Invalid raw transaction format"},
			JSONRPC: "2.0",
		}
	}

	// Decode raw transaction
	rawTxBytes, err := hexutil.Decode(rawTxHex)
	if err != nil {
		return &RPCResponse{
			ID:      req.ID,
			Error:   &RPCError{Code: -32602, Message: "Invalid raw transaction hex"},
			JSONRPC: "2.0",
		}
	}

	// Decode the transaction
	tx := new(types.Transaction)
	if err := tx.UnmarshalBinary(rawTxBytes); err != nil {
		p.logger.Info("Failed to decode transaction, proxying to L1", zap.Error(err))
		return p.proxyToL1(ctx, req)
	}

	// Recover sender
	from, err := p.extractSender(tx)
	if err != nil {
		p.logger.Info("Failed to recover sender, proxying to L1", zap.Error(err))
		return p.proxyToL1(ctx, req)
	}

	// Build privacy transaction view
	privateTx := &palTypes.PrivateTransaction{
		From:     from,
		To:       tx.To(),
		Value:    tx.Value(),
		Data:     tx.Data(),
		Gas:      tx.Gas(),
		GasPrice: tx.GasPrice(),
		Nonce:    tx.Nonce(),
	}

	// Intercept only ETH/native and ERC20 token transfers
	if !privateTx.IsPrivacyEligible() {
		p.logger.Info("Raw tx not privacy-eligible; proxying to L1",
			zap.String("hash", tx.Hash().Hex()),
			zap.Uint64("nonce", tx.Nonce()),
			zap.String("value", tx.Value().String()))
		return p.proxyToL1(ctx, req)
	}

	// Add to privacy mempool (alt mempool)
	if err := p.privacyMempool.AddTransaction(ctx, tx, from); err != nil {
		p.logger.Error("Failed to add raw tx to privacy mempool", zap.Error(err))
		return &RPCResponse{
			ID:      req.ID,
			Error:   &RPCError{Code: -32000, Message: fmt.Sprintf("Privacy mempool error: %v", err)},
			JSONRPC: "2.0",
		}
	}

	// Return hash to caller (same as raw tx hash)
	p.logger.Info("Raw tx added to privacy mempool", zap.String("hash", tx.Hash().Hex()))
	return &RPCResponse{ID: req.ID, Result: tx.Hash().Hex(), JSONRPC: "2.0"}
}

// handleEstimateGas handles eth_estimateGas with privacy overhead
func (p *PrivacyRPCProxy) handleEstimateGas(ctx context.Context, req *RPCRequest) *RPCResponse {
	if len(req.Params) == 0 {
		return &RPCResponse{
			ID:      req.ID,
			Error:   &RPCError{Code: -32602, Message: "Invalid params"},
			JSONRPC: "2.0",
		}
	}

	// Parse transaction request
	var txReq TransactionRequest
	paramBytes, err := json.Marshal(req.Params[0])
	if err != nil {
		return &RPCResponse{
			ID:      req.ID,
			Error:   &RPCError{Code: -32602, Message: "Invalid transaction params"},
			JSONRPC: "2.0",
		}
	}

	if err := json.Unmarshal(paramBytes, &txReq); err != nil {
		return &RPCResponse{
			ID:      req.ID,
			Error:   &RPCError{Code: -32602, Message: "Invalid transaction format"},
			JSONRPC: "2.0",
		}
	}

	// Convert to standard transaction
	tx, err := p.convertToTransaction(&txReq)
	if err != nil {
		return &RPCResponse{
			ID:      req.ID,
			Error:   &RPCError{Code: -32602, Message: fmt.Sprintf("Transaction conversion failed: %v", err)},
			JSONRPC: "2.0",
		}
	}

	// Estimate gas with privacy overhead
	gasEstimate, err := p.privacyMempool.EstimateGas(ctx, tx, txReq.From)
	if err != nil {
		p.logger.Error("Failed to estimate gas", zap.Error(err))
		// Fallback to L1 estimation
		return p.proxyToL1(ctx, req)
	}

	return &RPCResponse{
		ID:      req.ID,
		Result:  hexutil.Uint64(gasEstimate),
		JSONRPC: "2.0",
	}
}

// convertToTransaction converts TransactionRequest to types.Transaction
func (p *PrivacyRPCProxy) convertToTransaction(txReq *TransactionRequest) (*types.Transaction, error) {
	var (
		to       *common.Address
		value    = big.NewInt(0)
		data     []byte
		gas      uint64 = 21000
		gasPrice        = big.NewInt(1000000000) // 1 gwei default
		nonce    uint64 = 0
	)

	if txReq.To != nil {
		to = txReq.To
	}

	if txReq.Value != nil {
		value = (*big.Int)(txReq.Value)
	}

	if txReq.Data != nil {
		data = *txReq.Data
	}

	if txReq.Gas != nil {
		gas = uint64(*txReq.Gas)
	}

	if txReq.GasPrice != nil {
		gasPrice = (*big.Int)(txReq.GasPrice)
	}

	if txReq.Nonce != nil {
		nonce = uint64(*txReq.Nonce)
	}

	return types.NewTx(&types.LegacyTx{
		Nonce:    nonce,
		GasPrice: gasPrice,
		Gas:      gas,
		To:       to,
		Value:    value,
		Data:     data,
	}), nil
}

// extractSender recovers the sender address from a signed transaction
func (p *PrivacyRPCProxy) extractSender(tx *types.Transaction) (common.Address, error) {
	if tx == nil {
		return common.Address{}, fmt.Errorf("nil transaction")
	}
	// Determine the correct signer
	var signer types.Signer
	if tx.ChainId() != nil {
		signer = types.LatestSignerForChainID(tx.ChainId())
	} else {
		// Fallback for legacy transactions without chain ID
		signer = types.HomesteadSigner{}
	}
	from, err := types.Sender(signer, tx)
	if err != nil {
		return common.Address{}, err
	}
	return from, nil
}

// proxyToL1 proxies the request to L1
func (p *PrivacyRPCProxy) proxyToL1(ctx context.Context, req *RPCRequest) *RPCResponse {
	var result json.RawMessage
	err := p.l1RPC.CallContext(ctx, &result, req.Method, req.Params...)

	if err != nil {
		// Handle RPC errors
		if rpcErr, ok := err.(rpc.Error); ok {
			return &RPCResponse{
				ID:      req.ID,
				Error:   &RPCError{Code: rpcErr.ErrorCode(), Message: rpcErr.Error()},
				JSONRPC: "2.0",
			}
		}

		return &RPCResponse{
			ID:      req.ID,
			Error:   &RPCError{Code: -32000, Message: err.Error()},
			JSONRPC: "2.0",
		}
	}

	return &RPCResponse{
		ID:      req.ID,
		Result:  result,
		JSONRPC: "2.0",
	}
}

// handleHealth handles health check requests
func (p *PrivacyRPCProxy) handleHealth(w http.ResponseWriter, r *http.Request) {
	health := map[string]interface{}{
		"status": "healthy",
		"time":   time.Now().UTC().Format(time.RFC3339),
		"type":   "privacy-proxy",
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(health)
}

// sendResponse sends an RPC response
func (p *PrivacyRPCProxy) sendResponse(w http.ResponseWriter, response *RPCResponse) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// sendError sends an RPC error response
func (p *PrivacyRPCProxy) sendError(w http.ResponseWriter, id interface{}, code int, message string, data interface{}) {
	response := &RPCResponse{
		ID:      id,
		Error:   &RPCError{Code: code, Message: message, Data: data},
		JSONRPC: "2.0",
	}
	p.sendResponse(w, response)
}
