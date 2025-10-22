package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/nnlgsakib/pal/crypto"
	"github.com/nnlgsakib/pal/mempool"
	"github.com/nnlgsakib/pal/rpc"
	"github.com/nnlgsakib/pal/storage"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"
)

// startCmd represents the start command
var startCmd = &cobra.Command{
	Use:   "start",
	Short: "Start the PAL node",
	Long: `Start the PAL node which includes:
- RPC proxy server that intercepts write methods and proxies reads to L1
- Mempool/bundler service for managing UserOperations
- LevelDB storage for persistent data

The node will run until interrupted with Ctrl+C.`,
	Run: func(cmd *cobra.Command, args []string) {
		runStart()
	},
}

func init() {
	rootCmd.AddCommand(startCmd)

	// Add start-specific flags
	startCmd.Flags().Duration("bundle-interval", 10*time.Second, "Interval for bundling UserOperations")
	startCmd.Flags().Int("max-bundle-size", 10, "Maximum number of UserOps per bundle")
	startCmd.Flags().Duration("userop-ttl", 5*time.Minute, "Time-to-live for UserOperations in mempool")
	startCmd.Flags().String("entrypoint", "", "EntryPoint contract address")
	startCmd.Flags().String("private-key", "", "Private key for bundler operations")
	startCmd.Flags().String("privacy-contract", "", "PrivacyProxy contract address")

	// Production-hardening flags
	startCmd.Flags().String("private-key-file", "", "Path to file containing private key (hex)")
	startCmd.Flags().String("private-key-env", "", "Environment variable name holding the private key")
	startCmd.Flags().Int("rpc-rate-limit", 200, "Max JSON-RPC requests per second")
	startCmd.Flags().Int("rpc-burst", 400, "Burst capacity for JSON-RPC requests per second")
	startCmd.Flags().String("cors-origins", "*", "Comma-separated allowed CORS origins ('*' allows all)")
	startCmd.Flags().Int64("max-body-bytes", 1_000_000, "Maximum JSON-RPC request body size in bytes")
	startCmd.Flags().String("tls-cert", "", "Path to TLS certificate file for HTTPS")
	startCmd.Flags().String("tls-key", "", "Path to TLS private key file for HTTPS")

	// Bind flags to viper
	viper.BindPFlag("bundle-interval", startCmd.Flags().Lookup("bundle-interval"))
	viper.BindPFlag("max-bundle-size", startCmd.Flags().Lookup("max-bundle-size"))
	viper.BindPFlag("userop-ttl", startCmd.Flags().Lookup("userop-ttl"))
	viper.BindPFlag("entrypoint", startCmd.Flags().Lookup("entrypoint"))
	viper.BindPFlag("private-key", startCmd.Flags().Lookup("private-key"))
	viper.BindPFlag("privacy-contract", startCmd.Flags().Lookup("privacy-contract"))

	viper.BindPFlag("private-key-file", startCmd.Flags().Lookup("private-key-file"))
	viper.BindPFlag("private-key-env", startCmd.Flags().Lookup("private-key-env"))
	viper.BindPFlag("rpc.rate_limit", startCmd.Flags().Lookup("rpc-rate-limit"))
	viper.BindPFlag("rpc.burst", startCmd.Flags().Lookup("rpc-burst"))
	viper.BindPFlag("rpc.cors", startCmd.Flags().Lookup("cors-origins"))
	viper.BindPFlag("rpc.max_body_bytes", startCmd.Flags().Lookup("max-body-bytes"))
	viper.BindPFlag("rpc.tls_cert", startCmd.Flags().Lookup("tls-cert"))
	viper.BindPFlag("rpc.tls_key", startCmd.Flags().Lookup("tls-key"))
}

func runStart() {
	logger := GetLogger()
	logger.Info("Starting PAL node...")

	// Validate required configuration
	l1RPC := viper.GetString("l1-rpc")
	if l1RPC == "" {
		logger.Fatal("L1 RPC endpoint is required. Use --l1-rpc flag or set L1_RPC environment variable")
	}

	entrypoint := viper.GetString("entrypoint")
	if entrypoint == "" {
		logger.Fatal("EntryPoint contract address is required. Use --entrypoint flag or set ENTRYPOINT environment variable")
	}

	// Resolve private key securely: flag > file > env
	privateKey := viper.GetString("private-key")
	if privateKey == "" {
		pkFile := viper.GetString("private-key-file")
		pkEnv := viper.GetString("private-key-env")
		if pkFile != "" {
			data, err := os.ReadFile(pkFile)
			if err != nil {
				logger.Fatal("Failed to read private key file", zap.Error(err), zap.String("path", pkFile))
			}
			privateKey = string(bytes.TrimSpace(data))
		} else if pkEnv != "" {
			privateKey = strings.TrimSpace(os.Getenv(pkEnv))
			if privateKey == "" {
				logger.Fatal("Private key env var is empty", zap.String("env", pkEnv))
			}
		}
	}
	if privateKey == "" {
		logger.Fatal("Private key is required for bundler operations. Provide --private-key, --private-key-file or --private-key-env")
	}

	// Initialize storage
	dataDir := viper.GetString("data-dir")
	logger.Info("Initializing storage", zap.String("data-dir", dataDir))

	storage, err := storage.NewLevelDBStorage(dataDir)
	if err != nil {
		logger.Fatal("Failed to initialize storage", zap.Error(err))
	}
	defer storage.Close()

	// Connect to L1
	l1Client, err := ethclient.Dial(l1RPC)
	if err != nil {
		logger.Fatal("Failed to connect to L1", zap.Error(err))
	}

	// Initialize ring signature manager
	ringManager := crypto.NewRingSignatureManager()

	// Initialize privacy mempool service
	logger.Info("Initializing privacy mempool service")

	privacyMempoolService := mempool.NewPrivacyMempoolService(storage, l1Client, ringManager, logger)

	// Configure PrivacyProxy address
	privacyAddrHex := viper.GetString("privacy-contract")
	if privacyAddrHex == "" {
		// Attempt to load from deployments JSON
		wd, _ := os.Getwd()
		candidate := filepath.Join(wd, "..", "contracts", "deployments", "development_privacy_deployment.json")
		if data, err := os.ReadFile(candidate); err == nil {
			var dep struct {
				PrivacyProxy string `json:"privacyProxy"`
			}
			if err := json.Unmarshal(data, &dep); err == nil && dep.PrivacyProxy != "" {
				privacyAddrHex = dep.PrivacyProxy
				logger.Info("Loaded PrivacyProxy from deployments", zap.String("path", candidate), zap.String("address", privacyAddrHex))
			}
		}
	}
	if privacyAddrHex == "" {
		logger.Fatal("PrivacyProxy contract address is required. Use --privacy-contract or ensure deployments JSON exists.")
	}
	privacyAddr := common.HexToAddress(privacyAddrHex)

	// Initialize RPC proxy
	logger.Info("Initializing RPC proxy")
	host := viper.GetString("host")
	port := viper.GetInt("port")

	rpcProxy, err := rpc.NewRPCProxy(l1RPC, privacyMempoolService, logger)
	if err != nil {
		logger.Fatal("Failed to initialize RPC proxy", zap.Error(err))
	}

	// Configure RPC proxy production settings
	rate := viper.GetInt("rpc.rate_limit")
	burst := viper.GetInt("rpc.burst")
	cors := viper.GetString("rpc.cors")
	maxBody := viper.GetInt64("rpc.max_body_bytes")
	rpcProxy.ConfigureServer(rate, burst, cors, maxBody)

	// Start services
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Configure privacy contract for mempool
	if err := privacyMempoolService.ConfigurePrivacyContract(ctx, privacyAddr, privateKey); err != nil {
		logger.Fatal("Failed to configure privacy contract", zap.Error(err))
	}

	var wg sync.WaitGroup

	// Start privacy mempool service
	wg.Add(1)
	go func() {
		defer wg.Done()
		logger.Info("Starting privacy mempool service")
		if err := privacyMempoolService.Start(ctx); err != nil {
			logger.Error("Privacy mempool service error", zap.Error(err))
		}
	}()

	// Start RPC proxy
	wg.Add(1)
	go func() {
		defer wg.Done()
		logger.Info("Starting RPC proxy", zap.String("address", fmt.Sprintf("%s:%d", host, port)))
		cert := viper.GetString("rpc.tls_cert")
		key := viper.GetString("rpc.tls_key")
		var err error
		if cert != "" && key != "" {
			err = rpcProxy.StartTLS(port, cert, key)
		} else {
			err = rpcProxy.Start(port)
		}
		if err != nil {
			logger.Error("RPC proxy error", zap.Error(err))
		}
	}()

	// Wait for interrupt signal
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	logger.Info("PAL node started successfully",
		zap.String("rpc-address", fmt.Sprintf("http://%s:%d", host, port)),
		zap.String("l1-rpc", l1RPC),
		zap.String("data-dir", dataDir))

	// Block until we receive a signal
	<-sigChan
	logger.Info("Received interrupt signal, shutting down...")

	// Cancel context to stop services
	cancel()

	// Stop RPC proxy
	logger.Info("Stopping RPC proxy")
	if err := rpcProxy.Stop(ctx); err != nil {
		logger.Error("Error stopping RPC proxy", zap.Error(err))
	}

	// Stop privacy mempool service
	logger.Info("Stopping privacy mempool service")
	privacyMempoolService.Stop()

	// Wait for all goroutines to finish
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	// Wait for graceful shutdown or timeout
	select {
	case <-done:
		logger.Info("PAL node stopped gracefully")
	case <-time.After(30 * time.Second):
		logger.Warn("Shutdown timeout exceeded, forcing exit")
	}
}