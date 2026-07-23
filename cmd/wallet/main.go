// Command wallet runs the passkey wallet's local network, status service, test-network tools and demo.
package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"

	"passkeywallet/internal/aa"
	"passkeywallet/internal/bundler"
	"passkeywallet/internal/service"
)

const usage = `usage: wallet <command> [flags]
  local    simulated chain, bundler, sponsor and control endpoint (in memory, loopback only)
  serve    status service and web app
  demo     the interview story against real processes
  deploy   deploy to a test network (needs TESTNET_KEY; opt-in)
  bundler  bundler and sponsor for a test network (needs TESTNET_KEY; opt-in)`

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		log.Fatal(usage)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	run, ok := map[string]func(context.Context, []string) error{
		"local": runLocal, "serve": runServe, "demo": runDemo, "deploy": runDeploy, "bundler": runBundler,
	}[os.Args[1]]
	if !ok {
		log.Fatal(usage)
	}
	if err := run(ctx, os.Args[2:]); err != nil {
		log.Fatalf("%s: %v", os.Args[1], err)
	}
}

// listen serves until ctx ends. The default addresses only accept local connections.
func listen(ctx context.Context, addr string, h http.Handler) error {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func runLocal(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("local", flag.ExitOnError)
	chainPort := f.Int("chain-port", 18545, "chain JSON-RPC port")
	bundlerPort := f.Int("bundler-port", 14337, "bundler JSON-RPC port")
	controlPort := f.Int("control-port", 18546, "control port")
	out := f.String("write-profile", "", "write the deployed profile here")
	f.Parse(args)

	l, err := newLocal(ctx, *chainPort)
	if err != nil {
		return err
	}
	defer l.close()
	if *out != "" {
		if err := writeProfile(*out, l.profile); err != nil {
			return err
		}
	}
	b := &bundler.Bundler{Profile: l.profile, Sender: aa.Sender{Client: l.chain.Client(), Key: aa.LocalBundler}, QuoteKey: aa.LocalSponsor, MaxCost: big.NewInt(2e16)}
	rpcHandler, err := b.Handler()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, 2)
	go func() { errs <- listen(ctx, fmt.Sprintf("127.0.0.1:%d", *bundlerPort), rpcHandler) }()
	go func() { errs <- listen(ctx, fmt.Sprintf("127.0.0.1:%d", *controlPort), l.control(b)) }()
	log.Printf("simulated chain %d on :%d, bundler on :%d, control on :%d, clock starts %s", l.profile.ChainID, *chainPort, *bundlerPort, *controlPort, aa.LocalClock.Format(time.RFC3339))
	go l.mine(ctx)
	return <-errs
}

func writeProfile(path string, p aa.Profile) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func runServe(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("serve", flag.ExitOnError)
	profile := f.String("profile", "profiles/local-a.json", "network profile")
	addr := f.String("addr", "127.0.0.1:8787", "listen address")
	rpcURL := f.String("rpc", "http://127.0.0.1:18545", "chain JSON-RPC")
	bundlerURL := f.String("bundler", "http://127.0.0.1:14337", "bundler and sponsor JSON-RPC")
	db := f.String("db", "wallet.db", "SQLite file")
	web := f.String("web", "", "directory with the built web app")
	dev := f.String("dev", "", "local control endpoint, simulated profiles only")
	tenants := f.String("tenants", "profiles/tenants.json", "publishable tenant keys")
	timeout := f.Duration("submit-timeout", 5*time.Second, "how long to wait for the bundler")
	f.Parse(args)

	p, err := aa.LoadProfile(*profile)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(*tenants)
	if err != nil {
		return err
	}
	var keys map[string]string
	if err := json.Unmarshal(b, &keys); err != nil {
		return fmt.Errorf("%s: %w", *tenants, err)
	}
	s, err := service.New(ctx, service.Config{Profile: p, RPC: *rpcURL, Bundler: *bundlerURL, DB: *db, Tenants: keys, Web: *web, Dev: *dev, SubmitTimeout: *timeout})
	if err != nil {
		return err
	}
	defer s.Close()
	h, err := s.Handler()
	if err != nil {
		return err
	}
	log.Printf("status service for %s (%s, chain %d) on http://%s", p.Name, p.Kind, p.ChainID, *addr)
	return listen(ctx, *addr, h)
}

// testnetKey reads the key from the environment only after checking the test network.
func testnetKey(ctx context.Context, c *ethclient.Client) (*ecdsa.PrivateKey, error) {
	id, err := c.ChainID(ctx)
	if err != nil {
		return nil, err
	}
	if n := id.Uint64(); n != 11155111 && n != 84532 && n != 11155420 {
		return nil, fmt.Errorf("chain %d is not an allowed test network (Sepolia, Base Sepolia, OP Sepolia)", n)
	}
	k, err := crypto.HexToECDSA(os.Getenv("TESTNET_KEY"))
	if err != nil {
		return nil, errors.New("set TESTNET_KEY to a funded, disposable test-network key")
	}
	return k, nil
}

func runDeploy(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("deploy", flag.ExitOnError)
	rpcURL := f.String("rpc", "", "test-network JSON-RPC")
	name := f.String("name", "sepolia-a", "profile name")
	out := f.String("out", "profiles/sepolia-a.json", "profile to write")
	deposit := f.Int64("deposit-gwei", 20_000_000, "sponsor deposit")
	f.Parse(args)
	c, err := ethclient.DialContext(ctx, *rpcURL)
	if err != nil {
		return err
	}
	key, err := testnetKey(ctx, c)
	if err != nil {
		return err
	}
	p, err := aa.Deploy(ctx, aa.Sender{Client: c, Key: key}, crypto.PubkeyToAddress(key.PublicKey), new(big.Int).Mul(big.NewInt(*deposit), big.NewInt(1e9)))
	if err != nil {
		return err
	}
	p.Name, p.Kind, p.Confirmations, p.Clock = *name, "testnet", 3, "network time"
	p.RpID, p.Origins = "localhost", []string{"http://localhost:8787"}
	p.Recipients = nil // aliases exist only in the local profile
	log.Printf("deployed on chain %d; verify every address in an explorer before using %s", p.ChainID, *out)
	return writeProfile(*out, p)
}

func runBundler(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("bundler", flag.ExitOnError)
	rpcURL := f.String("rpc", "", "test-network JSON-RPC")
	profile := f.String("profile", "profiles/sepolia-a.json", "network profile")
	addr := f.String("addr", "127.0.0.1:14337", "listen address")
	f.Parse(args)
	p, err := aa.LoadProfile(*profile)
	if err != nil {
		return err
	}
	c, err := ethclient.DialContext(ctx, *rpcURL)
	if err != nil {
		return err
	}
	key, err := testnetKey(ctx, c)
	if err != nil {
		return err
	}
	b := &bundler.Bundler{Profile: p, Sender: aa.Sender{Client: c, Key: key}, QuoteKey: key, MaxCost: big.NewInt(2e16)}
	h, err := b.Handler()
	if err != nil {
		return err
	}
	return listen(ctx, *addr, h)
}
