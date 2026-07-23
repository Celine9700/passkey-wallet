// Package harness starts the network and service for tests and the demo, then acts as a wallet client.
package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"

	"passkeywallet/internal/aa"
	"passkeywallet/internal/service"
	"passkeywallet/internal/softkey"
)

// Stack runs the network and service separately so a proxy can interrupt calls to the bundler.
type Stack struct {
	Bin, Root, Dir string
	URL            string // service, http://localhost:port
	ChainURL       string
	Profile        aa.Profile
	Proxy          *Proxy

	control string
	addr    string
	netProc *exec.Cmd
	Log     *os.File

	mu      sync.Mutex // fault hooks kill the service from the proxy's goroutine
	service *exec.Cmd
}

type Options struct {
	Web           string
	Port          int // service port, 0 picks one
	SubmitTimeout time.Duration
}

var lastPort atomic.Int64

// freePort checks a fresh port each time, below the usual outgoing port range.
// Closing the listener leaves a small race before the child binds to the port.
func freePort() (int, error) {
	lastPort.CompareAndSwap(0, int64(20000+os.Getpid()%100*100))
	for range 200 {
		port := int(lastPort.Add(1))
		if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			return port, l.Close()
		}
	}
	return 0, errors.New("no free port")
}

// Start runs wallet local and wallet serve from the project root, using dir for private temporary files.
func Start(ctx context.Context, bin, root, dir string, o Options) (*Stack, error) {
	var ports [4]int
	for i := range ports {
		p, err := freePort()
		if err != nil {
			return nil, err
		}
		ports[i] = p
	}
	if o.Port != 0 {
		ports[3] = o.Port
	}
	logFile, err := os.Create(filepath.Join(dir, "processes.log"))
	if err != nil {
		return nil, err
	}
	s := &Stack{Bin: bin, Root: root, Dir: dir, Log: logFile, URL: fmt.Sprintf("http://localhost:%d", ports[3]), addr: fmt.Sprintf("127.0.0.1:%d", ports[3]),
		ChainURL: fmt.Sprintf("http://127.0.0.1:%d", ports[0]), control: fmt.Sprintf("http://127.0.0.1:%d", ports[2])}
	s.netProc = s.command("local", "-chain-port", fmt.Sprint(ports[0]), "-bundler-port", fmt.Sprint(ports[1]), "-control-port", fmt.Sprint(ports[2]))
	if err := s.netProc.Start(); err != nil {
		return nil, err
	}
	bundlerURL := fmt.Sprintf("http://127.0.0.1:%d", ports[1])
	if err := waitUp(ctx, bundlerURL); err != nil {
		s.Stop()
		return nil, fmt.Errorf("local network: %w (see %s)", err, logFile.Name())
	}
	if s.Proxy, err = newProxy(bundlerURL); err != nil {
		s.Stop()
		return nil, err
	}
	// The pinned profile, with only the origin changed to this run's port.
	if s.Profile, err = aa.LoadProfile(filepath.Join(root, "profiles/local-a.json")); err != nil {
		s.Stop()
		return nil, err
	}
	s.Profile.Origins = []string{s.URL}
	b, err := json.Marshal(s.Profile)
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "profile.json"), b, 0o600)
	}
	if err == nil {
		err = s.StartService(ctx, o)
	}
	if err != nil {
		s.Stop()
		return nil, err
	}
	return s, nil
}

func (s *Stack) command(args ...string) *exec.Cmd {
	c := exec.Command(s.Bin, args...)
	c.Stdout, c.Stderr = s.Log, s.Log
	return c
}

func (s *Stack) StartService(ctx context.Context, o Options) error {
	if o.SubmitTimeout == 0 {
		o.SubmitTimeout = 5 * time.Second
	}
	s.mu.Lock()
	s.service = s.command("serve", "-addr", s.addr, "-profile", filepath.Join(s.Dir, "profile.json"), "-tenants", filepath.Join(s.Root, "profiles/tenants.json"),
		"-rpc", s.ChainURL, "-bundler", s.Proxy.URL, "-dev", s.control, "-db", filepath.Join(s.Dir, "wallet.db"), "-web", o.Web, "-submit-timeout", o.SubmitTimeout.String())
	err := s.service.Start()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if err := waitUp(ctx, "http://"+s.addr+"/v1/profile"); err != nil {
		return fmt.Errorf("service: %w (see %s)", err, s.Log.Name())
	}
	return nil
}

// KillService sends SIGKILL and waits for the process to be gone.
func (s *Stack) KillService() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.service.Process.Signal(syscall.SIGKILL); err != nil {
		return err
	}
	s.service.Wait()
	s.service = nil
	return nil
}

func (s *Stack) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range []*exec.Cmd{s.service, s.netProc} {
		if c != nil && c.Process != nil {
			c.Process.Kill()
			c.Wait()
		}
	}
	if s.Proxy != nil {
		s.Proxy.close()
	}
	s.Log.Close()
}

func (s *Stack) Control(path string, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	r, err := http.Post(s.control+"/dev/"+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		m, _ := io.ReadAll(r.Body)
		return fmt.Errorf("control %s: %s", path, m)
	}
	return nil
}

func waitUp(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		if r, err := http.DefaultClient.Do(req); err == nil {
			r.Body.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s did not start", url)
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Proxy lets tests drop or delay messages between the service and the bundler.
type Proxy struct {
	URL string

	mu         sync.Mutex
	beforeSend func() bool // return false to drop the submission before the bundler sees it
	afterSend  func()      // runs after the bundler replies but before the service gets the reply
	stale      bool        // receipts name a transaction the chain does not have, as after a reorg
	sent       int
	srv        *http.Server
}

func newProxy(target string) (*Proxy, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &Proxy{URL: "http://" + l.Addr().String()}
	rp := httputil.NewSingleHostReverseProxy(u)
	p.srv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(b))
		p.mu.Lock()
		stale := p.stale
		p.mu.Unlock()
		if stale && bytes.Contains(b, []byte(`"eth_getUserOperationReceipt"`)) {
			var q struct {
				ID json.RawMessage `json:"id"`
			}
			if err := json.Unmarshal(b, &q); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"receipt":{"transactionHash":"%s"}}}`, q.ID, common.HexToHash("0xdead"))
			return
		}
		if !bytes.Contains(b, []byte(`"eth_sendUserOperation"`)) {
			rp.ServeHTTP(w, r)
			return
		}
		p.mu.Lock()
		before := p.beforeSend
		p.mu.Unlock()
		if before != nil && !before() {
			http.Error(w, "lost", http.StatusBadGateway)
			return
		}
		rec := &recorder{h: http.Header{}, code: 200}
		rp.ServeHTTP(rec, r.WithContext(context.WithoutCancel(r.Context())))
		p.mu.Lock()
		hook := p.afterSend
		p.sent++
		p.mu.Unlock()
		if hook != nil {
			hook()
		}
		for k, v := range rec.h {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.code)
		w.Write(rec.b.Bytes())
	})}
	go p.srv.Serve(l)
	return p, nil
}

func (p *Proxy) close() { p.srv.Close() }

// BeforeSend and AfterSend install a hook, or remove it with nil.
func (p *Proxy) BeforeSend(f func() bool) { p.mu.Lock(); p.beforeSend = f; p.mu.Unlock() }

func (p *Proxy) AfterSend(f func()) { p.mu.Lock(); p.afterSend = f; p.mu.Unlock() }

// StaleReceipts makes every receipt name a transaction that is not on the chain.
func (p *Proxy) StaleReceipts(on bool) { p.mu.Lock(); p.stale = on; p.mu.Unlock() }

// Sent counts submissions the bundler has answered.
func (p *Proxy) Sent() int { p.mu.Lock(); defer p.mu.Unlock(); return p.sent }

type recorder struct {
	h    http.Header
	code int
	b    bytes.Buffer
}

func (r *recorder) Header() http.Header         { return r.h }
func (r *recorder) WriteHeader(c int)           { r.code = c }
func (r *recorder) Write(b []byte) (int, error) { return r.b.Write(b) }

// Device holds the state and software passkeys for one simulated browser.
type Device struct {
	S       *Stack
	Tenant  string // publishable key
	Token   string
	Account common.Address
	Owner   *softkey.Passkey
	Backup  *softkey.Passkey
	n       int
}

func (s *Stack) NewDevice(tenantKey string) *Device {
	return &Device{S: s, Tenant: tenantKey, Owner: s.NewKey(), Backup: s.NewKey()}
}

func (s *Stack) NewKey() *softkey.Passkey { return softkey.New(s.Profile.RpID, s.URL) }

// Error is the service's typed refusal.
type Error struct {
	Status  int
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details"`
}

func (e *Error) Error() string { return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message) }

func (d *Device) Do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, d.S.URL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("X-Tenant-Key", d.Tenant)
	req.Header.Set("Authorization", "Bearer "+d.Token)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		w := struct{ Error Error }{}
		if err := json.NewDecoder(r.Body).Decode(&w); err != nil {
			return fmt.Errorf("%s %s: status %d", method, path, r.StatusCode)
		}
		w.Error.Status = r.StatusCode
		return &w.Error
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(r.Body).Decode(out)
}

func (d *Device) signIn(path string, key *softkey.Passkey, withKey bool) error {
	var c struct{ Challenge string }
	if err := d.Do("POST", "/v1/login/challenge", nil, &c); err != nil {
		return err
	}
	raw, err := decode64(c.Challenge)
	if err != nil {
		return err
	}
	in := map[string]any{"credentialId": key.ID, "challenge": c.Challenge, "assertion": hexutil.Bytes(key.Sign(raw))}
	if withKey {
		x, y := key.XY()
		in["x"], in["y"] = x, y
	}
	var out struct {
		Account common.Address
		Token   string
	}
	if err := d.Do("POST", path, in, &out); err != nil {
		return err
	}
	d.Account, d.Token = out.Account, out.Token
	return nil
}

func (d *Device) Register() error                  { return d.signIn("/v1/accounts", d.Owner, true) }
func (d *Device) Login(key *softkey.Passkey) error { return d.signIn("/v1/login", key, false) }
func (d *Device) State() (st service.AccountState, err error) {
	err = d.Do("GET", "/v1/account", nil, &st)
	return
}

// Quote asks for terms. It fills in the profile name and, if missing, a request id.
func (d *Device) Quote(t service.Terms) (*service.View, error) {
	t.Profile = d.S.Profile.Name
	if t.RequestID == "" {
		d.n++
		t.RequestID = fmt.Sprintf("%s-%d-%d", t.Action, d.n, time.Now().UnixNano())
	}
	var v service.View
	return &v, d.Do("POST", "/v1/quotes", t, &v)
}

// Submit sends an approval signed by a passkey.
func (d *Device) Submit(v *service.View, key *softkey.Passkey) (*service.View, error) {
	return d.SubmitRaw(v, key.Sign(v.OperationHash))
}

func (d *Device) SubmitRaw(v *service.View, sig []byte) (*service.View, error) {
	var out service.View
	return &out, d.Do("POST", "/v1/operations", map[string]any{"requestId": v.RequestID, "quoteId": v.QuoteID, "signature": hexutil.Bytes(sig)}, &out)
}

func (d *Device) Status(requestID string) (*service.View, error) {
	var v service.View
	return &v, d.Do("GET", "/v1/operations/"+requestID, nil, &v)
}

// Wait polls until the operation is final.
func (d *Device) Wait(requestID string) (*service.View, error) {
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		v, err := d.Status(requestID)
		if err != nil {
			return nil, err
		}
		switch v.State {
		case service.Confirmed, service.Failed, service.Expired:
			return v, nil
		}
		if time.Now().After(end) {
			return v, fmt.Errorf("%s is still %s", requestID, v.State)
		}
	}
}

// Run gets a quote, signs it with the supplied passkey and waits for success.
func (d *Device) Run(t service.Terms, key *softkey.Passkey) (*service.View, error) {
	v, err := d.Quote(t)
	if err != nil {
		return nil, err
	}
	if _, err := d.Submit(v, key); err != nil {
		return nil, err
	}
	v, err = d.Wait(v.RequestID)
	if err == nil && v.State != service.Confirmed {
		err = fmt.Errorf("%s ended as %s: %s", v.RequestID, v.State, v.Reason)
	}
	return v, err
}

func Pay(requestID, amount string) service.Terms {
	return service.Terms{RequestID: requestID, Action: "pay", Token: "TEST6", Recipient: "shop-1", Amount: amount}
}

// BackupTerms builds a setBackup request with the new credential's proof of possession.
func (d *Device) BackupTerms(key *softkey.Passkey) (service.Terms, error) {
	st, err := d.State()
	if err != nil {
		return service.Terms{}, err
	}
	x, y := key.XY()
	c, err := aa.BackupChallenge(d.S.Profile.Chain(), d.Account, st.Epoch, st.RecoveryNonce, x, y)
	return service.Terms{Action: "setBackup", CredentialID: key.ID, X: x.Hex(), Y: y.Hex(), Proof: hexutil.Encode(key.Sign(c))}, err
}

// Enroll registers the owner, funds the account with 40.00 and sets the backup.
func (d *Device) Enroll() error {
	if err := d.Register(); err != nil {
		return fmt.Errorf("register: %w", err)
	}
	if err := d.S.Control("fund", map[string]any{"account": d.Account}); err != nil {
		return err
	}
	t, err := d.BackupTerms(d.Backup)
	if err != nil {
		return err
	}
	if _, err := d.Run(t, d.Owner); err != nil {
		return fmt.Errorf("set backup: %w", err)
	}
	return nil
}

// Grant creates a session for shop-1 and returns its key and id.
func (d *Device) Grant(budget string, ttl uint64) (*softkey.Passkey, string, error) {
	st, err := d.State()
	if err != nil {
		return nil, "", err
	}
	k := d.S.NewKey()
	x, y := k.XY()
	_, err = d.Run(service.Terms{Action: "grantSession", Recipient: "shop-1", X: x.Hex(), Y: y.Hex(), Budget: budget, ValidUntil: st.Time + ttl}, d.Owner)
	return k, SessionID(x, y), err
}

// Build compiles the wallet binary once per call site.
func Build(root, dir string) (string, error) {
	bin := filepath.Join(dir, "wallet")
	c := exec.Command("go", "build", "-o", bin, "./cmd/wallet")
	c.Dir = root
	if out, err := c.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build: %v\n%s", err, strings.TrimSpace(string(out)))
	}
	return bin, nil
}
