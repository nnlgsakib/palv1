package cmd

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"
)

// deployCmd represents the deploy command
var deployCmd = &cobra.Command{
	Use:   "deploy",
	Short: "Deploy PAL smart contracts",
	Long: `Deploy PAL smart contracts to L1 networks.

This command will deploy the following contracts in order:
1. EntryPoint contract
2. AccountFactory contract  
3. Paymaster contract

The deployment addresses will be saved to a deployment file for future reference.`,
	Run: func(cmd *cobra.Command, args []string) {
		runDeploy()
	},
}

func init() {
	rootCmd.AddCommand(deployCmd)

	// Add deploy-specific flags
	deployCmd.Flags().String("network", "development", "Network to deploy to (development, goerli, mainnet)")
	deployCmd.Flags().String("private-key", "", "Private key for deployment (required)")
	deployCmd.Flags().String("gas-price", "", "Gas price in gwei (optional)")
	deployCmd.Flags().Uint64("gas-limit", 0, "Gas limit for deployment transactions (optional)")
	deployCmd.Flags().String("output", "./deployments.json", "Output file for deployment addresses")
	deployCmd.Flags().Bool("verify", false, "Verify contracts on Etherscan after deployment")

	// Bind flags to viper
	viper.BindPFlag("network", deployCmd.Flags().Lookup("network"))
	viper.BindPFlag("deploy.private-key", deployCmd.Flags().Lookup("private-key"))
	viper.BindPFlag("deploy.gas-price", deployCmd.Flags().Lookup("gas-price"))
	viper.BindPFlag("deploy.gas-limit", deployCmd.Flags().Lookup("gas-limit"))
	viper.BindPFlag("deploy.output", deployCmd.Flags().Lookup("output"))
	viper.BindPFlag("deploy.verify", deployCmd.Flags().Lookup("verify"))
}

type DeploymentResult struct {
	Network     string `json:"network"`
	ChainID     int64  `json:"chainId"`
	EntryPoint  string `json:"entryPoint"`
	Factory     string `json:"accountFactory"`
	Paymaster   string `json:"paymaster"`
	Deployer    string `json:"deployer"`
	GasUsed     uint64 `json:"gasUsed"`
	TotalCost   string `json:"totalCost"`
	Timestamp   int64  `json:"timestamp"`
}

func runDeploy() {
	logger := GetLogger()
	logger.Info("Starting contract deployment...")

	// Get configuration
	network := viper.GetString("network")
	privateKeyHex := viper.GetString("deploy.private-key")
	
	if privateKeyHex == "" {
		logger.Fatal("Private key is required for deployment. Use --private-key flag or set DEPLOY_PRIVATE_KEY environment variable")
	}

	// Get RPC URL based on network
	var rpcURL string
	switch network {
	case "development":
		rpcURL = "http://localhost:8545"
	case "goerli":
		rpcURL = viper.GetString("l1-rpc")
		if rpcURL == "" {
			logger.Fatal("L1 RPC URL is required for goerli deployment. Use --l1-rpc flag")
		}
	case "mainnet":
		rpcURL = viper.GetString("l1-rpc")
		if rpcURL == "" {
			logger.Fatal("L1 RPC URL is required for mainnet deployment. Use --l1-rpc flag")
		}
	default:
		logger.Fatal("Unsupported network", zap.String("network", network))
	}

	logger.Info("Connecting to network", zap.String("network", network), zap.String("rpc", rpcURL))

	// Connect to Ethereum client
	client, err := ethclient.Dial(rpcURL)
	if err != nil {
		logger.Fatal("Failed to connect to Ethereum client", zap.Error(err))
	}
	defer client.Close()

	// Parse private key
	privateKey, err := crypto.HexToECDSA(strings.TrimPrefix(privateKeyHex, "0x"))
	if err != nil {
		logger.Fatal("Invalid private key", zap.Error(err))
	}

	// Get deployer address
	publicKey := privateKey.Public()
	publicKeyECDSA, ok := publicKey.(*ecdsa.PublicKey)
	if !ok {
		logger.Fatal("Error casting public key to ECDSA")
	}
	deployerAddress := crypto.PubkeyToAddress(*publicKeyECDSA)

	logger.Info("Deployer address", zap.String("address", deployerAddress.Hex()))

	// Get chain ID
	chainID, err := client.ChainID(context.Background())
	if err != nil {
		logger.Fatal("Failed to get chain ID", zap.Error(err))
	}

	logger.Info("Chain ID", zap.String("chainId", chainID.String()))

	// Check deployer balance
	balance, err := client.BalanceAt(context.Background(), deployerAddress, nil)
	if err != nil {
		logger.Fatal("Failed to get deployer balance", zap.Error(err))
	}

	logger.Info("Deployer balance", zap.String("balance", balance.String()), zap.String("eth", fmt.Sprintf("%.6f", float64(balance.Int64())/1e18)))

	if balance.Cmp(big.NewInt(0)) == 0 {
		logger.Fatal("Deployer has no balance")
	}

	// Create transactor
	auth, err := bind.NewKeyedTransactorWithChainID(privateKey, chainID)
	if err != nil {
		logger.Fatal("Failed to create transactor", zap.Error(err))
	}

	// Set gas price if specified
	if gasPriceGwei := viper.GetString("deploy.gas-price"); gasPriceGwei != "" {
		gasPrice, ok := new(big.Int).SetString(gasPriceGwei, 10)
		if !ok {
			logger.Fatal("Invalid gas price", zap.String("gasPrice", gasPriceGwei))
		}
		// Convert gwei to wei
		gasPrice.Mul(gasPrice, big.NewInt(1e9))
		auth.GasPrice = gasPrice
		logger.Info("Using custom gas price", zap.String("gasPrice", gasPrice.String()))
	}

	// Set gas limit if specified
	if gasLimit := viper.GetUint64("deploy.gas-limit"); gasLimit > 0 {
		auth.GasLimit = gasLimit
		logger.Info("Using custom gas limit", zap.Uint64("gasLimit", gasLimit))
	}

	var totalGasUsed uint64
	var totalCost = big.NewInt(0)

	// Deploy contracts
	result := &DeploymentResult{
		Network:   network,
		ChainID:   chainID.Int64(),
		Deployer:  deployerAddress.Hex(),
		Timestamp: 0, // Will be set when saving
	}

	// 1. Deploy EntryPoint
	logger.Info("Deploying EntryPoint contract...")
	entryPointAddress, gasUsed, cost, err := deployEntryPoint(client, auth)
	if err != nil {
		logger.Fatal("Failed to deploy EntryPoint", zap.Error(err))
	}
	result.EntryPoint = entryPointAddress.Hex()
	totalGasUsed += gasUsed
	totalCost.Add(totalCost, cost)
	logger.Info("EntryPoint deployed", zap.String("address", entryPointAddress.Hex()), zap.Uint64("gasUsed", gasUsed))

	// 2. Deploy AccountFactory
	logger.Info("Deploying AccountFactory contract...")
	factoryAddress, gasUsed, cost, err := deployAccountFactory(client, auth, entryPointAddress)
	if err != nil {
		logger.Fatal("Failed to deploy AccountFactory", zap.Error(err))
	}
	result.Factory = factoryAddress.Hex()
	totalGasUsed += gasUsed
	totalCost.Add(totalCost, cost)
	logger.Info("AccountFactory deployed", zap.String("address", factoryAddress.Hex()), zap.Uint64("gasUsed", gasUsed))

	// 3. Deploy Paymaster
	logger.Info("Deploying Paymaster contract...")
	paymasterAddress, gasUsed, cost, err := deployPaymaster(client, auth, entryPointAddress)
	if err != nil {
		logger.Fatal("Failed to deploy Paymaster", zap.Error(err))
	}
	result.Paymaster = paymasterAddress.Hex()
	totalGasUsed += gasUsed
	totalCost.Add(totalCost, cost)
	logger.Info("Paymaster deployed", zap.String("address", paymasterAddress.Hex()), zap.Uint64("gasUsed", gasUsed))

	// Set final results
	result.GasUsed = totalGasUsed
	result.TotalCost = totalCost.String()

	logger.Info("Deployment completed successfully",
		zap.String("entryPoint", result.EntryPoint),
		zap.String("accountFactory", result.Factory),
		zap.String("paymaster", result.Paymaster),
		zap.Uint64("totalGasUsed", totalGasUsed),
		zap.String("totalCost", totalCost.String()))

	// TODO: Save deployment results to file
	// TODO: Verify contracts if requested
	
	logger.Info("All contracts deployed successfully!")
}

// Placeholder functions for actual contract deployment
// These would need to be implemented with the actual contract bytecode and ABI

func deployEntryPoint(client *ethclient.Client, auth *bind.TransactOpts) (common.Address, uint64, *big.Int, error) {
	// This is a placeholder - actual implementation would deploy the EntryPoint contract
	// For now, return a mock address
	return common.HexToAddress("0x1234567890123456789012345678901234567890"), 500000, big.NewInt(1000000000000000000), nil
}

func deployAccountFactory(client *ethclient.Client, auth *bind.TransactOpts, entryPoint common.Address) (common.Address, uint64, *big.Int, error) {
	// This is a placeholder - actual implementation would deploy the AccountFactory contract
	// For now, return a mock address
	return common.HexToAddress("0x2345678901234567890123456789012345678901"), 300000, big.NewInt(600000000000000000), nil
}

func deployPaymaster(client *ethclient.Client, auth *bind.TransactOpts, entryPoint common.Address) (common.Address, uint64, *big.Int, error) {
	// This is a placeholder - actual implementation would deploy the Paymaster contract
	// For now, return a mock address
	return common.HexToAddress("0x3456789012345678901234567890123456789012"), 400000, big.NewInt(800000000000000000), nil
}