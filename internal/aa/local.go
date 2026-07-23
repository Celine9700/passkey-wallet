package aa

import (
	"context"
	"crypto/ecdsa"
	"math/big"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/ethclient/simulated"
	"github.com/ethereum/go-ethereum/node"
	"github.com/ethereum/go-ethereum/params"
)

// Anyone can derive these keys from the labels below. Use them only on the simulated chain.
var (
	LocalDeployer = localKey("local deployer")
	LocalBundler  = localKey("local bundler")
	LocalSponsor  = localKey("local sponsor quote signer")
	// LocalClock starts at noon UTC so tests have plenty of time before the daily limit resets.
	LocalClock = time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
)

func localKey(label string) *ecdsa.PrivateKey {
	k, err := crypto.ToECDSA(crypto.Keccak256([]byte("passkey-wallet test only: " + label)))
	if err != nil {
		panic(err)
	}
	return k
}

type ChainOptions struct {
	ChainID  uint64 // default 1337
	NoP256   bool   // Prague rules: no P-256 precompile, so OpenZeppelin falls back to Solidity
	HTTPPort int    // 0 keeps the chain in process
}

func Ether(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(params.Ether)) }

// NewLocalChain starts an in-memory chain at LocalClock. It uses Osaka rules unless NoP256 is set.
func NewLocalChain(o ChainOptions) (*simulated.Backend, error) {
	alloc := types.GenesisAlloc{
		crypto.PubkeyToAddress(LocalDeployer.PublicKey): {Balance: Ether(1000)},
		crypto.PubkeyToAddress(LocalBundler.PublicKey):  {Balance: Ether(1000)},
		Create2Deployer: {Balance: new(big.Int), Code: create2Code},
	}
	b := simulated.NewBackend(alloc, func(n *node.Config, e *ethconfig.Config) {
		cfg := *params.AllDevChainProtocolChanges
		cfg.AmsterdamTime, cfg.BogotaTime = nil, nil // keep the simulation on the selected fork
		if o.NoP256 {
			cfg.OsakaTime = nil
		}
		if o.ChainID != 0 {
			cfg.ChainID = new(big.Int).SetUint64(o.ChainID)
			e.NetworkId = o.ChainID
		}
		e.Genesis.Config = &cfg
		if o.HTTPPort != 0 {
			n.HTTPHost, n.HTTPPort, n.HTTPModules = "127.0.0.1", o.HTTPPort, []string{"eth", "net", "web3"}
		}
	})
	head, err := b.Client().HeaderByNumber(context.Background(), nil)
	if err == nil {
		err = b.AdjustTime(LocalClock.Sub(time.Unix(int64(head.Time), 0)))
	}
	if err != nil {
		b.Close()
		return nil, err
	}
	return b, nil
}

// DeployLocal deploys to a local chain and fills in the local-a profile.
func DeployLocal(ctx context.Context, c simulated.Client, mine func()) (Profile, error) {
	p, err := Deploy(ctx, Sender{Client: c, Key: LocalDeployer, Mine: mine}, crypto.PubkeyToAddress(LocalSponsor.PublicKey), Ether(100))
	if err != nil {
		return p, err
	}
	p.Name, p.Kind, p.Confirmations = "local-a", "simulated", 1
	p.RpID, p.Origins = "localhost", []string{"http://localhost:8787"}
	p.Recipients = map[string]common.Address{"shop-1": common.HexToAddress("0x5000000000000000000000000000000000000001"), "shop-2": common.HexToAddress("0x5000000000000000000000000000000000000002")}
	p.Clock = LocalClock.Format(time.RFC3339) + " fixed start, advances with blocks"
	return p, nil
}
