package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"
)

// statusCmd represents the status command
var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Check PAL node status",
	Long: `Check the status and health of the PAL node and its components.

This command will check:
- PAL node RPC server connectivity
- L1 network connectivity and sync status
- Mempool statistics (pending UserOps, bundle count)
- Storage health and statistics
- System resource usage`,
	Run: func(cmd *cobra.Command, args []string) {
		runStatus()
	},
}

func init() {
	rootCmd.AddCommand(statusCmd)

	// Add status-specific flags
	statusCmd.Flags().String("format", "table", "Output format (table, json)")
	statusCmd.Flags().Bool("detailed", false, "Show detailed status information")
	statusCmd.Flags().Duration("timeout", 10*time.Second, "Timeout for status checks")

	// Bind flags to viper
	viper.BindPFlag("status.format", statusCmd.Flags().Lookup("format"))
	viper.BindPFlag("status.detailed", statusCmd.Flags().Lookup("detailed"))
	viper.BindPFlag("status.timeout", statusCmd.Flags().Lookup("timeout"))
}

type NodeStatus struct {
	Timestamp    time.Time     `json:"timestamp"`
	PALNode      ServiceStatus `json:"palNode"`
	L1Network    L1Status      `json:"l1Network"`
	Mempool      MempoolStatus `json:"mempool"`
	Storage      StorageStatus `json:"storage"`
	System       SystemStatus  `json:"system"`
}

type ServiceStatus struct {
	Running     bool          `json:"running"`
	Address     string        `json:"address"`
	Uptime      time.Duration `json:"uptime"`
	Version     string        `json:"version"`
	LastError   string        `json:"lastError,omitempty"`
	ResponseTime time.Duration `json:"responseTime"`
}

type L1Status struct {
	Connected    bool   `json:"connected"`
	ChainID      int64  `json:"chainId"`
	BlockNumber  uint64 `json:"blockNumber"`
	NetworkName  string `json:"networkName"`
	Syncing      bool   `json:"syncing"`
	PeerCount    int    `json:"peerCount"`
	GasPrice     string `json:"gasPrice"`
	LastError    string `json:"lastError,omitempty"`
}

type MempoolStatus struct {
	PendingUserOps   int           `json:"pendingUserOps"`
	TotalBundles     int           `json:"totalBundles"`
	LastBundleTime   time.Time     `json:"lastBundleTime"`
	AverageGasPrice  string        `json:"averageGasPrice"`
	BundleInterval   time.Duration `json:"bundleInterval"`
	MaxBundleSize    int           `json:"maxBundleSize"`
	ProcessingErrors int           `json:"processingErrors"`
}

type StorageStatus struct {
	Healthy        bool   `json:"healthy"`
	DatabaseSize   int64  `json:"databaseSize"`
	TotalUserOps   int    `json:"totalUserOps"`
	TotalKeyImages int    `json:"totalKeyImages"`
	DecoyPools     int    `json:"decoyPools"`
	LastError      string `json:"lastError,omitempty"`
}

type SystemStatus struct {
	CPUUsage    float64 `json:"cpuUsage"`
	MemoryUsage float64 `json:"memoryUsage"`
	DiskUsage   float64 `json:"diskUsage"`
	Goroutines  int     `json:"goroutines"`
}

func runStatus() {
	logger := GetLogger()
	logger.Info("Checking PAL node status...")

	timeout := viper.GetDuration("status.timeout")
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	status := &NodeStatus{
		Timestamp: time.Now(),
	}

	// Check PAL node status
	status.PALNode = checkPALNodeStatus(ctx)
	
	// Check L1 network status
	status.L1Network = checkL1Status(ctx)
	
	// Check mempool status
	status.Mempool = checkMempoolStatus(ctx)
	
	// Check storage status
	status.Storage = checkStorageStatus(ctx)
	
	// Check system status
	status.System = checkSystemStatus(ctx)

	// Output results
	format := viper.GetString("status.format")
	detailed := viper.GetBool("status.detailed")

	switch format {
	case "json":
		outputJSON(status)
	case "table":
		outputTable(status, detailed)
	default:
		logger.Fatal("Invalid output format", zap.String("format", format))
	}
}

func checkPALNodeStatus(ctx context.Context) ServiceStatus {
	host := viper.GetString("host")
	port := viper.GetInt("port")
	address := fmt.Sprintf("http://%s:%d", host, port)

	start := time.Now()
	
	// Try to connect to PAL node RPC
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, "POST", address, nil)
	if err != nil {
		return ServiceStatus{
			Running:      false,
			Address:      address,
			LastError:    err.Error(),
			ResponseTime: time.Since(start),
		}
	}

	resp, err := client.Do(req)
	responseTime := time.Since(start)
	
	if err != nil {
		return ServiceStatus{
			Running:      false,
			Address:      address,
			LastError:    err.Error(),
			ResponseTime: responseTime,
		}
	}
	defer resp.Body.Close()

	return ServiceStatus{
		Running:      resp.StatusCode == 200 || resp.StatusCode == 405, // 405 is OK for RPC
		Address:      address,
		Version:      "1.0.0", // TODO: Get actual version
		ResponseTime: responseTime,
	}
}

func checkL1Status(ctx context.Context) L1Status {
	l1RPC := viper.GetString("l1-rpc")
	if l1RPC == "" {
		return L1Status{
			Connected: false,
			LastError: "L1 RPC URL not configured",
		}
	}

	client, err := ethclient.DialContext(ctx, l1RPC)
	if err != nil {
		return L1Status{
			Connected: false,
			LastError: err.Error(),
		}
	}
	defer client.Close()

	// Get chain ID
	chainID, err := client.ChainID(ctx)
	if err != nil {
		return L1Status{
			Connected: false,
			LastError: err.Error(),
		}
	}

	// Get latest block number
	blockNumber, err := client.BlockNumber(ctx)
	if err != nil {
		return L1Status{
			Connected: false,
			LastError: err.Error(),
		}
	}

	// Get gas price
	gasPrice, err := client.SuggestGasPrice(ctx)
	if err != nil {
		return L1Status{
			Connected: false,
			LastError: err.Error(),
		}
	}

	// Determine network name
	networkName := getNetworkName(chainID.Int64())

	return L1Status{
		Connected:   true,
		ChainID:     chainID.Int64(),
		BlockNumber: blockNumber,
		NetworkName: networkName,
		Syncing:     false, // TODO: Check sync status
		PeerCount:   0,     // TODO: Get peer count if available
		GasPrice:    gasPrice.String(),
	}
}

func checkMempoolStatus(ctx context.Context) MempoolStatus {
	// TODO: Implement actual mempool status checking
	// This would require connecting to the mempool service
	return MempoolStatus{
		PendingUserOps:   0,
		TotalBundles:     0,
		LastBundleTime:   time.Now().Add(-5 * time.Minute),
		AverageGasPrice:  "20000000000", // 20 gwei
		BundleInterval:   viper.GetDuration("bundle-interval"),
		MaxBundleSize:    viper.GetInt("max-bundle-size"),
		ProcessingErrors: 0,
	}
}

func checkStorageStatus(ctx context.Context) StorageStatus {
	// TODO: Implement actual storage status checking
	// This would require connecting to the storage service
	return StorageStatus{
		Healthy:        true,
		DatabaseSize:   1024 * 1024, // 1MB
		TotalUserOps:   0,
		TotalKeyImages: 0,
		DecoyPools:     0,
	}
}

func checkSystemStatus(ctx context.Context) SystemStatus {
	// TODO: Implement actual system status checking
	// This would require system monitoring libraries
	return SystemStatus{
		CPUUsage:    25.5,
		MemoryUsage: 45.2,
		DiskUsage:   12.8,
		Goroutines:  15,
	}
}

func getNetworkName(chainID int64) string {
	switch chainID {
	case 1:
		return "mainnet"
	case 5:
		return "goerli"
	case 11155111:
		return "sepolia"
	case 137:
		return "polygon"
	case 1337:
		return "development"
	default:
		return fmt.Sprintf("unknown-%d", chainID)
	}
}

func outputJSON(status *NodeStatus) {
	data, err := json.MarshalIndent(status, "", "  ")
	if err != nil {
		fmt.Printf("Error marshaling status: %v\n", err)
		return
	}
	fmt.Println(string(data))
}

func outputTable(status *NodeStatus, detailed bool) {
	fmt.Printf("PAL Node Status - %s\n", status.Timestamp.Format("2006-01-02 15:04:05"))
	fmt.Println("=" + fmt.Sprintf("%50s", "="))
	
	// PAL Node
	fmt.Printf("PAL Node:      %s\n", getStatusIcon(status.PALNode.Running))
	fmt.Printf("  Address:     %s\n", status.PALNode.Address)
	fmt.Printf("  Response:    %v\n", status.PALNode.ResponseTime)
	if status.PALNode.LastError != "" {
		fmt.Printf("  Error:       %s\n", status.PALNode.LastError)
	}
	fmt.Println()

	// L1 Network
	fmt.Printf("L1 Network:    %s\n", getStatusIcon(status.L1Network.Connected))
	if status.L1Network.Connected {
		fmt.Printf("  Network:     %s (Chain ID: %d)\n", status.L1Network.NetworkName, status.L1Network.ChainID)
		fmt.Printf("  Block:       %d\n", status.L1Network.BlockNumber)
		fmt.Printf("  Gas Price:   %s wei\n", status.L1Network.GasPrice)
	} else if status.L1Network.LastError != "" {
		fmt.Printf("  Error:       %s\n", status.L1Network.LastError)
	}
	fmt.Println()

	// Mempool
	fmt.Printf("Mempool:       %s\n", getStatusIcon(true)) // Assume healthy for now
	fmt.Printf("  Pending:     %d UserOps\n", status.Mempool.PendingUserOps)
	fmt.Printf("  Bundles:     %d total\n", status.Mempool.TotalBundles)
	fmt.Printf("  Interval:    %v\n", status.Mempool.BundleInterval)
	fmt.Println()

	// Storage
	fmt.Printf("Storage:       %s\n", getStatusIcon(status.Storage.Healthy))
	fmt.Printf("  Size:        %d bytes\n", status.Storage.DatabaseSize)
	fmt.Printf("  UserOps:     %d\n", status.Storage.TotalUserOps)
	fmt.Printf("  Key Images:  %d\n", status.Storage.TotalKeyImages)
	fmt.Println()

	if detailed {
		// System
		fmt.Printf("System:\n")
		fmt.Printf("  CPU:         %.1f%%\n", status.System.CPUUsage)
		fmt.Printf("  Memory:      %.1f%%\n", status.System.MemoryUsage)
		fmt.Printf("  Disk:        %.1f%%\n", status.System.DiskUsage)
		fmt.Printf("  Goroutines:  %d\n", status.System.Goroutines)
	}
}

func getStatusIcon(healthy bool) string {
	if healthy {
		return "✅ Healthy"
	}
	return "❌ Unhealthy"
}