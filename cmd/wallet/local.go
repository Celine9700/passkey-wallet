package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethclient/simulated"

	"passkeywallet/contracts"
	"passkeywallet/internal/aa"
	"passkeywallet/internal/bundler"
)

// local seals a block when a transaction is waiting or once a second if the chain is idle.
type local struct {
	chain   *simulated.Backend
	profile aa.Profile

	mu     sync.Mutex // guards sealing, clock changes and funded
	funded map[common.Address]bool
}

func newLocal(ctx context.Context, port int) (*local, error) {
	c, err := aa.NewLocalChain(aa.ChainOptions{HTTPPort: port})
	if err != nil {
		return nil, err
	}
	p, err := aa.DeployLocal(ctx, c.Client(), func() { c.Commit() })
	if err != nil {
		c.Close()
		return nil, err
	}
	return &local{chain: c, profile: p, funded: map[common.Address]bool{}}, nil
}

func (l *local) close() { l.mu.Lock(); defer l.mu.Unlock(); l.chain.Close() }

func (l *local) seal() { l.mu.Lock(); defer l.mu.Unlock(); l.chain.Commit() }

func (l *local) mine(ctx context.Context) {
	last := time.Now()
	for t := time.NewTicker(50 * time.Millisecond); ; {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		n, err := l.chain.Client().PendingTransactionCount(ctx)
		if err != nil {
			log.Printf("pending transactions: %v", err)
			continue
		}
		if n > 0 || time.Since(last) >= time.Second {
			l.seal()
			last = time.Now()
		}
	}
}

// control lets local tests change the simulation over loopback. Testnets never expose it.
func (l *local) control(b *bundler.Bundler) http.Handler {
	mux := http.NewServeMux()
	handle := func(path string, f func(r *http.Request) error) {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			if err := f(r); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintln(w, `{"ok":true}`)
		})
	}
	handle("/dev/fund", func(r *http.Request) error {
		var q struct {
			Account common.Address `json:"account"`
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			return err
		}
		l.mu.Lock()
		done := l.funded[q.Account]
		l.funded[q.Account] = true
		l.mu.Unlock()
		if done {
			return nil // the fixture starts every account with exactly 40.00
		}
		data, err := contracts.Token.ABI.Pack("mint", q.Account, big.NewInt(40_000_000))
		if err != nil {
			return err
		}
		_, err = aa.Sender{Client: l.chain.Client(), Key: aa.LocalDeployer}.Do(r.Context(), &l.profile.Token.Address, nil, data)
		return err
	})
	handle("/dev/advance", func(r *http.Request) error {
		var q struct {
			Seconds int64 `json:"seconds"`
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			return err
		}
		if q.Seconds <= 0 || q.Seconds > 40*86400 {
			return fmt.Errorf("seconds must be between 1 and 40 days")
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		l.chain.Commit() // the clock moves only between blocks
		return l.chain.AdjustTime(time.Duration(q.Seconds) * time.Second)
	})
	handle("/dev/sponsor", func(r *http.Request) error {
		var q struct {
			Refuse bool `json:"refuse"`
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			return err
		}
		b.Refuse.Store(q.Refuse)
		return nil
	})
	return mux
}
