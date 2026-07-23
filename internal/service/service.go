// Package service quotes wallet operations, saves their status and checks the result on chain.
// It never handles users' signing keys or saves approval signatures to disk.
package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"passkeywallet/contracts"
	"passkeywallet/internal/aa"
	"passkeywallet/internal/bundler"
)

type Config struct {
	Profile       aa.Profile
	RPC, Bundler  string            // JSON-RPC endpoints
	DB            string            // SQLite file
	Tenants       map[string]string // publishable tenant key -> tenant name
	Web           string            // directory with the built web app, optional
	Dev           string            // local chain control endpoint, simulated profile only
	SubmitTimeout time.Duration
}

type Service struct {
	p       aa.Profile
	cfg     Config
	store   *store
	chain   *ethclient.Client
	bundler *rpc.Client

	mu         sync.Mutex
	challenges map[string]time.Time
}

func New(ctx context.Context, cfg Config) (*Service, error) {
	if cfg.Dev != "" && cfg.Profile.Kind != "simulated" {
		return nil, errors.New("the dev endpoint is only allowed with a simulated profile")
	}
	chain, err := ethclient.DialContext(ctx, cfg.RPC)
	if err != nil {
		return nil, fmt.Errorf("chain rpc: %w", err)
	}
	b, err := rpc.DialContext(ctx, cfg.Bundler)
	if err != nil {
		return nil, fmt.Errorf("bundler rpc: %w", err)
	}
	s := &Service{p: cfg.Profile, cfg: cfg, chain: chain, bundler: b, challenges: map[string]time.Time{}}
	if err := s.checkNetwork(ctx); err != nil {
		return nil, err
	}
	if s.store, err = openStore(cfg.DB, cfg.Profile.ChainID); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Service) Close() error { return s.store.db.Close() }

// checkNetwork stops startup if the chain, bundler and pinned profile disagree.
func (s *Service) checkNetwork(ctx context.Context) error {
	id, err := s.chain.ChainID(ctx)
	if err != nil {
		return fmt.Errorf("chain id: %w", err)
	}
	var bid hexutil.Uint64
	if err := s.bundler.CallContext(ctx, &bid, "eth_chainId"); err != nil {
		return fmt.Errorf("bundler chain id: %w", err)
	}
	if id.Uint64() != s.p.ChainID || uint64(bid) != s.p.ChainID {
		return fmt.Errorf("network mismatch: profile %d, chain %s, bundler %d", s.p.ChainID, id, bid)
	}
	var eps []common.Address
	if err := s.bundler.CallContext(ctx, &eps, "eth_supportedEntryPoints"); err != nil {
		return fmt.Errorf("bundler entry points: %w", err)
	}
	if !slices.Contains(eps, s.p.EntryPoint) {
		return fmt.Errorf("bundler does not support EntryPoint %s", s.p.EntryPoint)
	}
	return nil
}

// HTTP routes

func (s *Service) Handler() (http.Handler, error) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/profile", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, s.p) })
	mux.HandleFunc("POST /v1/login/challenge", s.public(s.challenge))
	mux.HandleFunc("POST /v1/accounts", s.public(s.register))
	mux.HandleFunc("POST /v1/login", s.public(s.login))
	mux.HandleFunc("GET /v1/account", s.private(func(r *http.Request, who identity) (any, error) { return s.state(r.Context(), who.account) }))
	mux.HandleFunc("GET /v1/sessions/{id}", s.private(s.getSession))
	mux.HandleFunc("POST /v1/quotes", s.private(s.postQuote))
	mux.HandleFunc("POST /v1/operations", s.private(s.postOperation))
	mux.HandleFunc("GET /v1/operations/{requestId}", s.private(s.getOperation))
	mux.HandleFunc("POST /v1/disclosures", s.private(s.postDisclosure))
	if s.cfg.Dev != "" {
		u, err := url.Parse(s.cfg.Dev)
		if err != nil {
			return nil, err
		}
		mux.Handle("/dev/", httputil.NewSingleHostReverseProxy(u))
	}
	if s.cfg.Web != "" {
		mux.Handle("/", http.FileServer(http.Dir(s.cfg.Web)))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		// Without CORS, other sites can't read responses. Check the origin to block their writes too.
		if o := r.Header.Get("Origin"); r.Method != http.MethodGet && o != "" && !slices.Contains(s.p.Origins, o) {
			fail(w, &apiError{http.StatusForbidden, "origin_not_allowed", "this origin is not in the profile", nil})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		mux.ServeHTTP(w, r)
	}), nil
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Warn("write response", "err", err)
	}
}

func fail(w http.ResponseWriter, err error) {
	var e *apiError
	if !errors.As(err, &e) {
		slog.Error("request failed", "err", err)
		e = &apiError{http.StatusBadGateway, "unavailable", "the service could not complete the request", nil}
	}
	reply(w, e.status, map[string]any{"error": e})
}

func decode(r *http.Request, v any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return bad("malformed JSON: " + err.Error())
	}
	if d.More() {
		return bad("trailing data after the JSON body")
	}
	return nil
}

// public routes need only the tenant's publishable key.
func (s *Service) public(f func(r *http.Request, tenant string) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenant, ok := s.cfg.Tenants[r.Header.Get("X-Tenant-Key")]
		if !ok {
			fail(w, &apiError{http.StatusUnauthorized, "unauthorized", "unknown tenant key", nil})
			return
		}
		v, err := f(r, tenant)
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, v)
	}
}

// private routes require a token tied to one tenant, network and account.
func (s *Service) private(f func(r *http.Request, who identity) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		who, ok, err := s.store.byToken(r.Context(), tokenHash(token))
		if err == nil && !ok {
			err = &apiError{http.StatusUnauthorized, "unauthorized", "sign in again", nil}
		}
		var v any
		if err == nil {
			v, err = f(r, who)
		}
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, v)
	}
}

func tokenHash(t string) string { h := sha256.Sum256([]byte(t)); return hex.EncodeToString(h[:]) }

func random() string {
	b := make([]byte, 32)
	rand.Read(b) // the runtime aborts if it can't get random bytes
	return base64.RawURLEncoding.EncodeToString(b)
}

// Sign-in

const challengeTTL = 2 * time.Minute

func (s *Service) challenge(*http.Request, string) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for c, exp := range s.challenges {
		if now.After(exp) {
			delete(s.challenges, c)
		}
	}
	if len(s.challenges) >= 10_000 {
		return nil, &apiError{http.StatusTooManyRequests, "busy", "too many open challenges", nil}
	}
	c := random()
	s.challenges[c] = now.Add(challengeTTL)
	return map[string]string{"challenge": c}, nil
}

type loginRequest struct {
	CredentialID string        `json:"credentialId"`
	X            string        `json:"x,omitempty"`
	Y            string        `json:"y,omitempty"`
	Challenge    string        `json:"challenge"`
	Assertion    hexutil.Bytes `json:"assertion"`
}

// verifyLogin consumes the challenge so nobody can reuse the same assertion.
func (s *Service) verifyLogin(q loginRequest, x, y common.Hash) error {
	s.mu.Lock()
	exp, ok := s.challenges[q.Challenge]
	delete(s.challenges, q.Challenge)
	s.mu.Unlock()
	if !ok || time.Now().After(exp) {
		return &apiError{http.StatusUnauthorized, "unauthorized", "the challenge is unknown or expired", nil}
	}
	return s.verifyAssertion(q.Assertion, q.Challenge, x, y)
}

// verifyAssertion repeats the on-chain checks and also verifies the origin and relying party.
func (s *Service) verifyAssertion(encoded []byte, challenge string, x, y common.Hash) error {
	refuse := func(err error) error {
		var pe *protocol.Error
		msg := err.Error()
		if errors.As(err, &pe) {
			msg = pe.Details
		}
		return &apiError{http.StatusForbidden, "assertion_rejected", strings.TrimSuffix(msg, ": <nil>"), nil}
	}
	r, sv, authData, clientData, err := aa.DecodeAssertion(encoded)
	if err != nil {
		return refuse(err)
	}
	var p protocol.ParsedCredentialAssertionData
	if err := json.Unmarshal(clientData, &p.Response.CollectedClientData); err != nil {
		return refuse(fmt.Errorf("client data: %w", err))
	}
	if err := p.Response.AuthenticatorData.Unmarshal(authData); err != nil {
		return refuse(err)
	}
	if p.Response.Signature, err = asn1.Marshal(struct{ R, S *big.Int }{r, sv}); err != nil {
		return refuse(err)
	}
	p.Raw.AssertionResponse.ClientDataJSON, p.Raw.AssertionResponse.AuthenticatorData = clientData, authData
	key, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
		Curve:         int64(webauthncose.P256), XCoord: x[:], YCoord: y[:],
	})
	if err != nil {
		return refuse(err)
	}
	if err := p.Verify(challenge, s.p.RpID, "", s.p.Origins, nil, nil, protocol.TopOriginExplicitVerificationMode, false, true, true, key, protocol.SignaturePolicy{}); err != nil {
		return refuse(err)
	}
	return nil
}

func (s *Service) issue(ctx context.Context, who identity, credentialID, role string) (any, error) {
	token := random()
	if err := s.store.addToken(ctx, who, tokenHash(token), credentialID, time.Now().Add(24*time.Hour)); err != nil {
		return nil, err
	}
	return map[string]any{"account": who.account, "token": token, "role": role}, nil
}

// register requires proof that the caller controls the owner key.
// Anyone can read the public key once the account is on chain.
func (s *Service) register(r *http.Request, tenant string) (any, error) {
	var q loginRequest
	if err := decode(r, &q); err != nil {
		return nil, err
	}
	if !wordPattern.MatchString(q.X) || !wordPattern.MatchString(q.Y) || !credPattern.MatchString(q.CredentialID) {
		return nil, bad("credentialId, x and y are required")
	}
	c := credential{id: q.CredentialID, x: common.HexToHash(q.X), y: common.HexToHash(q.Y)}
	if err := s.verifyLogin(q, c.x, c.y); err != nil {
		return nil, err
	}
	account, err := aa.AccountAddress(r.Context(), s.chain, s.p, c.x, c.y, 0)
	if err != nil {
		return nil, err
	}
	who := identity{tenant, account}
	added, err := s.store.addOwner(r.Context(), who, c)
	if err != nil {
		return nil, err
	}
	if !added {
		return nil, conflict("already_registered", "sign in with this passkey instead")
	}
	return s.issue(r.Context(), who, c.id, "owner")
}

// login finds the account from the credential, so a second device needs only its backup passkey.
func (s *Service) login(r *http.Request, tenant string) (any, error) {
	var q loginRequest
	if err := decode(r, &q); err != nil {
		return nil, err
	}
	c, err := s.store.credentialByID(r.Context(), tenant, q.CredentialID)
	if err != nil {
		return nil, err
	}
	if c == nil || c.role == "pending" {
		return nil, &apiError{http.StatusUnauthorized, "unauthorized", "this passkey is not registered here", nil}
	}
	if err := s.verifyLogin(q, c.x, c.y); err != nil {
		return nil, err
	}
	return s.issue(r.Context(), identity{tenant, c.account}, c.id, c.role)
}

func (s *Service) getSession(r *http.Request, who identity) (any, error) {
	id := r.PathValue("id")
	if !wordPattern.MatchString(id) {
		return nil, bad("malformed session id")
	}
	st, err := s.state(r.Context(), who.account)
	if err != nil {
		return nil, err
	}
	if !st.Deployed {
		return nil, decline("not_enrolled", "finish enrollment first", nil)
	}
	ses, err := s.session(r.Context(), who.account, id)
	if err != nil {
		return nil, err
	}
	active := ses.validUntil != 0 && !ses.revoked && ses.epoch == st.Epoch && st.Time <= ses.validUntil
	return map[string]any{"sessionId": id, "active": active, "revoked": ses.revoked, "validUntil": ses.validUntil, "recipient": ses.recipient, "remaining": ses.left.String()}, nil
}

func (s *Service) postDisclosure(r *http.Request, who identity) (any, error) {
	var q struct {
		RequestID string `json:"requestId"`
		Claim     string `json:"claim"`
	}
	if err := decode(r, &q); err != nil {
		return nil, err
	}
	if !idPattern.MatchString(q.RequestID) || q.Claim != "membership" {
		return nil, bad("requestId and claim \"membership\" are required")
	}
	return map[string]bool{"shared": true}, s.store.disclose(r.Context(), who, q.RequestID, q.Claim)
}

// Quotes

// View is what clients see of an operation.
type View struct {
	RequestID     string         `json:"requestId"`
	Action        string         `json:"action"`
	State         string         `json:"state"`
	Reason        string         `json:"reason,omitempty"`
	Reconciled    bool           `json:"reconciled"` // false if the latest chain check failed
	Network       string         `json:"network"`
	NetworkKind   string         `json:"networkKind"`
	ChainID       uint64         `json:"chainId"`
	EntryPoint    common.Address `json:"entryPoint"`
	Account       common.Address `json:"account"`
	Nonce         string         `json:"nonce"`
	OperationHash common.Hash    `json:"operationHash"`
	Transaction   string         `json:"transactionHash,omitempty"`
	Block         uint64         `json:"blockNumber,omitempty"`
	QuoteID       string         `json:"quoteId"`
	Sponsored     bool           `json:"sponsored"`
	Sponsor       string         `json:"sponsor"`
	ExpiresAt     uint64         `json:"expiresAt"`
	MaxUserFee    string         `json:"maxUserFeeWei"`
	SponsorMax    string         `json:"sponsorMaxCostWei"`
	Epoch         uint32         `json:"epoch"`
	RecoveryNonce uint32         `json:"recoveryNonce"`
	Op            *aa.UserOp     `json:"userOp,omitempty"` // while prepared
	AccountState  *AccountState  `json:"accountState,omitempty"`
}

func (s *Service) view(o *operation) *View {
	v := &View{RequestID: o.requestID, Action: o.terms.Action, State: o.state, Reason: o.reason, Reconciled: true,
		Network: s.p.Name, NetworkKind: s.p.Kind, ChainID: s.p.ChainID, EntryPoint: o.entryPoint, Account: o.who.account,
		Nonce: o.nonce, OperationHash: o.opHash, Transaction: o.txHash, Block: o.block, QuoteID: o.quoteID,
		Sponsored: true, Sponsor: o.quote.Sponsor, ExpiresAt: o.validUntil, MaxUserFee: "0", SponsorMax: o.quote.SponsorMax,
		Epoch: o.quote.Epoch, RecoveryNonce: o.quote.RecoveryNonce}
	if o.state == Prepared {
		v.Op = &o.quote.Op
	}
	return v
}

func termsChanged() error {
	return conflict("terms_changed", "this request id was already used with different terms")
}

func (s *Service) postQuote(r *http.Request, who identity) (any, error) {
	ctx := r.Context()
	var t Terms
	if err := decode(r, &t); err != nil {
		return nil, err
	}
	if e := t.validate(s.p); e != nil {
		return nil, e
	}
	termsHash, err := t.hash()
	if err != nil {
		return nil, err
	}
	old, err := s.store.op(ctx, who, t.RequestID)
	if err != nil {
		return nil, err
	}
	if old != nil && old.termsHash != termsHash {
		return nil, termsChanged()
	}
	if old != nil && old.state != Prepared {
		return s.reconciled(ctx, old), nil // a retry gets the original operation
	}
	if err := s.settleUnresolved(ctx, who); err != nil {
		return nil, err
	}
	if t.CredentialID != "" {
		c, err := s.store.credentialByID(ctx, who.tenant, t.CredentialID)
		if err != nil {
			return nil, err
		}
		if c != nil && !(t.Action == "setBackup" && c.role == "backup" && c.account == who.account) && c.role != "pending" {
			return nil, conflict("credential_in_use", "use a separate passkey")
		}
	}
	st, err := s.state(ctx, who.account)
	if err != nil {
		return nil, err
	}
	if _, err := s.preflight(ctx, &t, st); err != nil {
		return nil, err
	}
	if old != nil && old.nonce == st.nonce.String() && old.validUntil > st.Time+10 && old.quote.Epoch == st.Epoch && old.quote.RecoveryNonce == st.RecoveryNonce {
		return s.view(old), nil
	}
	o, err := s.build(ctx, who, t, termsHash, st)
	if err != nil {
		return nil, err
	}
	saved, err := s.store.saveQuote(ctx, o)
	if err != nil {
		return nil, err
	}
	if !saved { // a concurrent request with the same id won
		cur, err := s.store.op(ctx, who, t.RequestID)
		if err != nil {
			return nil, err
		}
		if cur == nil || cur.termsHash != termsHash {
			return nil, termsChanged()
		}
		return s.view(cur), nil
	}
	return s.view(o), nil
}

// settleUnresolved refuses new work while an earlier operation could still move money.
func (s *Service) settleUnresolved(ctx context.Context, who identity) error {
	u, err := s.store.unresolvedOp(ctx, who)
	if err != nil || u == nil {
		return err
	}
	if v := s.reconciled(ctx, u); unresolved(v.State) {
		e := conflict("unresolved_operation", "an earlier operation has no final outcome yet")
		e.Details = map[string]any{"requestId": v.RequestID, "state": v.State}
		return e
	}
	return nil
}

// build sets the gas limits and gets the sponsor's signature for one operation.
// This local bundler accepts fixed gas limits. Use eth_estimateUserOperationGas
// with a bundler that requires limits close to actual usage.
func (s *Service) build(ctx context.Context, who identity, t Terms, termsHash string, st *AccountState) (*operation, error) {
	callData, err := t.callData(s.p, st)
	if err != nil {
		return nil, fmt.Errorf("encode call: %w", err)
	}
	head, err := s.chain.HeaderByNumber(ctx, nil)
	if err != nil {
		return nil, err
	}
	tip, err := s.chain.SuggestGasTipCap(ctx)
	if err != nil {
		return nil, err
	}
	fee := new(big.Int).Add(tip, new(big.Int).Mul(head.BaseFee, big.NewInt(2)))
	op := aa.UserOp{Sender: who.account, Nonce: (*hexutil.Big)(st.nonce), CallData: callData, CallGasLimit: 250_000,
		VerificationGasLimit: 500_000, PreVerificationGas: 100_000, MaxFeePerGas: (*hexutil.Big)(fee), MaxPriorityFeePerGas: (*hexutil.Big)(tip)}
	if t.Action == "setBackup" { // verifies a second assertion on chain
		op.CallGasLimit = 700_000
	}
	if !st.Deployed {
		c, err := s.store.credentialByRole(ctx, who, "owner")
		if err != nil {
			return nil, err
		}
		if c == nil {
			return nil, errors.New("owner credential missing for an undeployed account")
		}
		op.Factory = &s.p.Factory
		if op.FactoryData, err = contracts.Factory.ABI.Pack("createAccount", c.x, c.y, new(big.Int)); err != nil {
			return nil, err
		}
		op.VerificationGasLimit = 1_000_000
	}
	var sp bundler.Sponsorship
	err = s.bundler.CallContext(ctx, &sp, "pm_getPaymasterData", op, s.p.EntryPoint, hexutil.Uint64(s.p.ChainID), map[string]any{})
	if err != nil {
		var re rpc.Error
		if errors.As(err, &re) {
			return nil, decline("sponsor_refused", re.Error(), map[string]any{"sponsored": false})
		}
		return nil, &apiError{http.StatusBadGateway, "sponsor_unavailable", "the sponsor did not answer; nothing was charged", nil}
	}
	if sp.Paymaster != s.p.Paymaster || sp.ValidUntil == 0 {
		return nil, errors.New("the sponsor returned an unexpected paymaster or no expiry")
	}
	op.Paymaster, op.PaymasterData = &sp.Paymaster, sp.PaymasterData
	op.PaymasterVerificationGasLimit, op.PaymasterPostOpGasLimit = sp.PaymasterVerificationGasLimit, sp.PaymasterPostOpGasLimit
	return &operation{who: who, requestID: t.RequestID, termsHash: termsHash, terms: t, state: Prepared, entryPoint: s.p.EntryPoint,
		nonce: st.nonce.String(), opHash: op.Hash(s.p.EntryPoint, s.p.Chain()), quoteID: random()[:22], validUntil: uint64(sp.ValidUntil), fromBlock: st.Block,
		quote: quote{Op: op, Epoch: st.Epoch, RecoveryNonce: st.RecoveryNonce, Sponsor: sp.Sponsor.Name, SponsorMax: op.MaxCost().String()}}, nil
}

// Submission

func (s *Service) postOperation(r *http.Request, who identity) (any, error) {
	ctx := r.Context()
	var q struct {
		RequestID string        `json:"requestId"`
		QuoteID   string        `json:"quoteId"`
		Signature hexutil.Bytes `json:"signature"`
	}
	if err := decode(r, &q); err != nil {
		return nil, err
	}
	o, err := s.store.op(ctx, who, q.RequestID)
	if err != nil {
		return nil, err
	}
	if o == nil {
		return nil, &apiError{http.StatusNotFound, "not_found", "no such request", nil}
	}
	if o.state != Prepared {
		return s.reconciled(ctx, o), nil
	}
	if o.quoteID != q.QuoteID {
		return nil, conflict("quote_superseded", "the quote changed; review it again")
	}
	if err := s.settleUnresolved(ctx, who); err != nil {
		return nil, err
	}
	st, err := s.state(ctx, who.account)
	if err != nil {
		return nil, err
	}
	if st.Time >= o.validUntil || st.nonce.String() != o.nonce {
		return nil, conflict("quote_expired", "the quote expired; request a new one and approve again")
	}
	if err := s.verifySigner(ctx, o, q.Signature); err != nil {
		return nil, err
	}
	won, err := s.store.approve(ctx, o, q.QuoteID) // save the approval before sending the operation
	if err != nil {
		return nil, err
	}
	if !won {
		return s.current(ctx, who, q.RequestID)
	}
	o.state = Approved

	// Finish submitting even if the client disconnects.
	sendCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.cfg.SubmitTimeout)
	defer cancel()
	op := o.quote.Op
	op.Signature = q.Signature
	var got common.Hash
	next, reason := Submitted, ""
	if err := s.bundler.CallContext(sendCtx, &got, "eth_sendUserOperation", op, o.entryPoint); err != nil {
		// Even after a refusal, the signed operation can still land before it expires.
		next, reason = Unknown, "no confirmation from the bundler: "+err.Error()
	} else if got != o.opHash {
		next, reason = Unknown, "the bundler answered with another operation hash"
	}
	if err := s.store.move(context.WithoutCancel(ctx), o, next, reason, "", 0); err != nil {
		return nil, err
	}
	return s.current(ctx, who, q.RequestID)
}

// verifySigner checks the approval against the credential the action needs.
func (s *Service) verifySigner(ctx context.Context, o *operation, sig []byte) error {
	role := signerRole(o.terms.Action)
	if role == "session" {
		ses, err := s.session(ctx, o.who.account, o.terms.SessionID)
		if err != nil {
			return err
		}
		d := sha256.Sum256(o.opHash[:])
		key := ecdsa.PublicKey{Curve: elliptic.P256(), X: ses.x.Big(), Y: ses.y.Big()}
		if len(sig) != 64 || !ecdsa.Verify(&key, d[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return &apiError{http.StatusForbidden, "assertion_rejected", "the session signature is not valid", nil}
		}
		return nil
	}
	c, err := s.store.credentialByRole(ctx, o.who, role)
	if err != nil {
		return err
	}
	if c == nil {
		return &apiError{http.StatusForbidden, "assertion_rejected", "no " + role + " credential is registered", nil}
	}
	return s.verifyAssertion(sig, base64.RawURLEncoding.EncodeToString(o.opHash[:]), c.x, c.y)
}

// Reconciliation

func (s *Service) getOperation(r *http.Request, who identity) (any, error) {
	return s.current(r.Context(), who, r.PathValue("requestId"))
}

func (s *Service) current(ctx context.Context, who identity, requestID string) (*View, error) {
	o, err := s.store.op(ctx, who, requestID)
	if err != nil {
		return nil, err
	}
	if o == nil {
		return nil, &apiError{http.StatusNotFound, "not_found", "no such request", nil}
	}
	v := s.reconciled(ctx, o)
	if v.State == Confirmed || v.State == Failed {
		if v.AccountState, err = s.state(ctx, who.account); err != nil {
			slog.Warn("account state unavailable", "err", err)
			v.Reconciled = false
		}
	}
	return v, nil
}

// reconciled checks the saved operation on chain and keeps the last known state if the check fails.
func (s *Service) reconciled(ctx context.Context, o *operation) *View {
	if !unresolved(o.state) {
		return s.view(o)
	}
	if err := s.reconcile(ctx, o); err != nil {
		slog.Warn("reconcile", "request", o.requestID, "err", err)
		v := s.view(o)
		v.Reconciled = false
		return v
	}
	cur, err := s.store.op(ctx, o.who, o.requestID)
	if err != nil || cur == nil {
		slog.Error("reload after reconcile", "err", err)
		v := s.view(o)
		v.Reconciled = false
		return v
	}
	return s.view(cur)
}

const quietPeriod = 30 // seconds without a receipt before submitted is shown as unknown

func (s *Service) reconcile(ctx context.Context, o *operation) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Use the same head for the receipt search and the expiry check.
	head, err := s.chain.HeaderByNumber(ctx, nil)
	if err != nil {
		return err
	}
	rcpt, err := s.receipt(ctx, o, head.Number)
	if err != nil {
		return err
	}
	if rcpt != nil {
		if rcpt.Sender != o.who.account || rcpt.Nonce.ToInt().String() != o.nonce {
			return fmt.Errorf("receipt for %s names another account or nonce", o.opHash)
		}
		block := rcpt.Receipt.BlockNumber.Uint64()
		tx := rcpt.Receipt.TxHash.Hex()
		if head.Number.Uint64()+1 < block+s.p.Confirmations {
			if o.state == Included && o.block == block {
				return nil
			}
			return s.store.move(ctx, o, Included, "", tx, block)
		}
		if rcpt.Success {
			return s.store.move(ctx, o, Confirmed, "", tx, block)
		}
		return s.store.move(ctx, o, Failed, rcpt.Reason, tx, block)
	}
	// The signed sponsorship sets the deadline for inclusion. Allow another
	// 12 seconds per extra confirmation before declaring the operation expired.
	if head.Time >= o.validUntil+12*(s.p.Confirmations-1) {
		return s.store.move(ctx, o, Expired, "not included before the sponsorship expired", "", 0)
	}
	nonce, err := aa.ReadAt(ctx, s.chain, head.Number, contracts.EntryPoint.ABI, s.p.EntryPoint, "getNonce", o.who.account, new(big.Int))
	if err != nil {
		return err
	}
	if o.state == Included {
		return s.store.move(ctx, o, Unknown, "the including block was reorganized away", "", 0)
	}
	if nonce[0].(*big.Int).Cmp(num(o.nonce)) > 0 && s.p.Confirmations == 1 {
		return s.store.move(ctx, o, Failed, "another operation used this nonce", "", 0)
	}
	if o.state != Unknown && time.Now().Unix()-o.updated > quietPeriod {
		return s.store.move(ctx, o, Unknown, "no receipt yet", "", 0)
	}
	return nil
}

// receipt uses the bundler's transaction hash as a hint and checks the receipt on chain.
// If the hash is missing, stale or points to a different operation, search the chain logs.
// That also covers a bundler that missed a reorg.
func (s *Service) receipt(ctx context.Context, o *operation, head *big.Int) (*bundler.Receipt, error) {
	from := func(tx common.Hash) (*bundler.Receipt, error) {
		r, err := s.chain.TransactionReceipt(ctx, tx)
		if errors.Is(err, ethereum.NotFound) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return bundler.Parse(r, o.entryPoint, o.opHash)
	}
	var hint *struct {
		Receipt struct {
			TransactionHash common.Hash `json:"transactionHash"`
		} `json:"receipt"`
	}
	if err := s.bundler.CallContext(ctx, &hint, "eth_getUserOperationReceipt", o.opHash); err != nil {
		slog.Warn("bundler receipt unavailable, using chain logs", "err", err)
	} else if hint != nil {
		if out, err := from(hint.Receipt.TransactionHash); err != nil || out != nil {
			return out, err
		}
		slog.Warn("bundler named a transaction without this operation, using chain logs", "tx", hint.Receipt.TransactionHash)
	}
	logs, err := s.chain.FilterLogs(ctx, ethereum.FilterQuery{FromBlock: new(big.Int).SetUint64(o.fromBlock), ToBlock: head,
		Addresses: []common.Address{o.entryPoint}, Topics: [][]common.Hash{{contracts.EntryPoint.ABI.Events["UserOperationEvent"].ID}, {o.opHash}}})
	if err != nil || len(logs) == 0 {
		return nil, err
	}
	out, err := from(logs[0].TxHash)
	if err == nil && out == nil {
		err = fmt.Errorf("transaction %s left the chain while it was read", logs[0].TxHash)
	}
	return out, err
}
