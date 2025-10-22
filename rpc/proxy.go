package rpc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/nnlgsakib/pal/mempool"
)

// RPCProxy handles RPC requests and routes them appropriately
type RPCProxy struct {
	privacyProxy   *PrivacyRPCProxy
	logger         *zap.Logger
	server         *http.Server
	// Production-hardening config
	rateLimit      int
	rateBurst      int
	allowAllCORS   bool
	allowedOrigins []string
	maxBodyBytes   int64
	// Simple token bucket state
	mu             sync.Mutex
	tokens         int
	lastRefill     time.Time
}

// NewRPCProxy creates a new RPC proxy with privacy features
func NewRPCProxy(l1URL string, privacyMempool *mempool.PrivacyMempoolService, logger *zap.Logger) (*RPCProxy, error) {
	// Create privacy proxy
	privacyProxy, err := NewPrivacyRPCProxy(l1URL, privacyMempool, logger)
	if err != nil {
		return nil, fmt.Errorf("failed to create privacy proxy: %w", err)
	}

	proxy := &RPCProxy{
		privacyProxy: privacyProxy,
		logger:       logger,
		rateLimit:    200,
		rateBurst:    400,
		allowAllCORS: true,
		maxBodyBytes: 1_000_000,
		tokens:       400,
		lastRefill:   time.Now(),
	}

	return proxy, nil
}

// ConfigureServer sets production-related server options
func (p *RPCProxy) ConfigureServer(rate, burst int, cors string, maxBody int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if rate > 0 {
		p.rateLimit = rate
	}
	if burst > 0 {
		p.rateBurst = burst
		if p.tokens > burst {
			p.tokens = burst
		}
	}
	p.maxBodyBytes = maxBody
	cors = strings.TrimSpace(cors)
	if cors == "*" || cors == "" {
		p.allowAllCORS = true
		p.allowedOrigins = nil
	} else {
		p.allowAllCORS = false
		parts := strings.Split(cors, ",")
		p.allowedOrigins = make([]string, 0, len(parts))
		for _, o := range parts {
			o = strings.TrimSpace(o)
			if o != "" {
				p.allowedOrigins = append(p.allowedOrigins, o)
			}
		}
	}
}

// Start starts the RPC proxy server
func (p *RPCProxy) Start(port int) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", p.handleRPC)
	mux.HandleFunc("/health", p.handleHealth)
	mux.HandleFunc("/metrics", p.handleMetrics)

	p.server = &http.Server{
		Addr:         fmt.Sprintf(":%d", port),
		Handler:      mux,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
	}

	p.logger.Info("Starting RPC proxy server", zap.Int("port", port))
	return p.server.ListenAndServe()
}

// StartTLS starts the RPC proxy server with TLS
func (p *RPCProxy) StartTLS(port int, certPath, keyPath string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", p.handleRPC)
	mux.HandleFunc("/health", p.handleHealth)
	mux.HandleFunc("/metrics", p.handleMetrics)

	p.server = &http.Server{
		Addr:         fmt.Sprintf(":%d", port),
		Handler:      mux,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
	}

	p.logger.Info("Starting RPC proxy server (TLS)", zap.Int("port", port))
	return p.server.ListenAndServeTLS(certPath, keyPath)
}

// Stop stops the RPC proxy server
func (p *RPCProxy) Stop(ctx context.Context) error {
	if p.server != nil {
		return p.server.Shutdown(ctx)
	}
	return nil
}

// allowRequest applies a simple token bucket rate limiter
func (p *RPCProxy) allowRequest() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	// Refill tokens per-second
	elapsed := now.Sub(p.lastRefill)
	if elapsed >= time.Second {
		// Calculate whole seconds elapsed
		secs := int(elapsed / time.Second)
		add := secs * p.rateLimit
		p.tokens += add
		if p.tokens > p.rateBurst {
			p.tokens = p.rateBurst
		}
		p.lastRefill = now
	}
	if p.tokens > 0 {
		p.tokens--
		return true
	}
	return false
}

// corsAllowed checks Origin against allowed list
func (p *RPCProxy) corsAllowed(origin string) bool {
	if p.allowAllCORS || origin == "" {
		return true
	}
	for _, o := range p.allowedOrigins {
		if origin == o {
			return true
		}
	}
	return false
}

// handleRPC handles all RPC requests by delegating to privacy proxy
func (p *RPCProxy) handleRPC(w http.ResponseWriter, r *http.Request) {
	// Enforce max body size early
	if p.maxBodyBytes > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, p.maxBodyBytes)
	}

	// CORS handling
	origin := r.Header.Get("Origin")
	if !p.corsAllowed(origin) {
		http.Error(w, "Forbidden origin", http.StatusForbidden)
		return
	}
	if p.allowAllCORS {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	} else if origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}
	w.Header().Set("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

	if r.Method == "OPTIONS" {
		w.WriteHeader(http.StatusOK)
		return
	}

	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Rate limiting
	if !p.allowRequest() {
		http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
		return
	}

	// Read request body
	body, err := io.ReadAll(r.Body)
	if err != nil {
		p.logger.Error("Failed to read request body", zap.Error(err))
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	// Parse JSON-RPC request
	var req RPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		p.logger.Error("Failed to parse JSON-RPC request", zap.Error(err))
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	// Handle request through privacy proxy
	ctx := r.Context()
	response := p.privacyProxy.HandleRequest(ctx, &req)

	// Send response
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		p.logger.Error("Failed to encode response", zap.Error(err))
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
}

// handleHealth handles health check requests
func (p *RPCProxy) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"status": "healthy",
		"time":   time.Now().UTC().Format(time.RFC3339),
	})
}

// handleMetrics exposes basic metrics for observability
func (p *RPCProxy) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	stats := p.privacyProxy.privacyMempool.GetStats()
	// Include rate limiter state
	p.mu.Lock()
	limiter := map[string]interface{}{
		"rate": p.rateLimit,
		"burst": p.rateBurst,
		"tokens": p.tokens,
	}
	p.mu.Unlock()

	resp := map[string]interface{}{
		"privacyMempool": stats,
		"rateLimiter":    limiter,
		"time":           time.Now().UTC().Format(time.RFC3339),
	}
	json.NewEncoder(w).Encode(resp)
}