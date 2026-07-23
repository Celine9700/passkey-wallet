package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"regexp"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"

	"passkeywallet/contracts"
	"passkeywallet/internal/aa"
)

// Terms describes the user's request. Omitting the action means a payment.
type Terms struct {
	RequestID string `json:"requestId"`
	Profile   string `json:"profile"`
	Action    string `json:"action,omitempty"`

	Token     string `json:"token,omitempty"`
	Recipient string `json:"recipient,omitempty"` // alias in the profile, or an address
	Amount    string `json:"amountBaseUnits,omitempty"`

	SessionID  string `json:"sessionId,omitempty"`
	Budget     string `json:"budgetBaseUnits,omitempty"`
	ValidUntil uint64 `json:"validUntil,omitempty"`

	// Public key of the session, backup or new owner, and the backup's proof of possession.
	X            string `json:"x,omitempty"`
	Y            string `json:"y,omitempty"`
	CredentialID string `json:"credentialId,omitempty"`
	Proof        string `json:"proof,omitempty"`
}

var (
	idPattern     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	amountPattern = regexp.MustCompile(`^[1-9][0-9]{0,29}$`)
	wordPattern   = regexp.MustCompile(`^0x[0-9a-f]{64}$`)
	credPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{16,1000}$`)
	proofPattern  = regexp.MustCompile(`^0x([0-9a-f]{2})+$`)
)

// apiError carries a client-facing message and a stable code the SDK recognizes.
type apiError struct {
	status  int
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

func (e *apiError) Error() string { return e.Code + ": " + e.Message }

func bad(msg string) *apiError { return &apiError{http.StatusBadRequest, "invalid_request", msg, nil} }

func decline(code, msg string, details map[string]any) *apiError {
	return &apiError{http.StatusUnprocessableEntity, code, msg, details}
}

func conflict(code, msg string) *apiError {
	return &apiError{http.StatusConflict, code, msg, nil}
}

func (t *Terms) hash() (string, error) {
	b, err := json.Marshal(t)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), err
}

// signerRole says which credential must approve an action. The contract enforces the same table.
func signerRole(action string) string {
	switch action {
	case "startRecovery", "finalizeRecovery":
		return "backup"
	case "sessionPay":
		return "session"
	}
	return "owner"
}

func (t *Terms) validate(p aa.Profile) *apiError {
	if !idPattern.MatchString(t.RequestID) {
		return bad("requestId must be 1 to 64 letters, digits, dots, dashes or underscores")
	}
	if t.Profile != p.Name {
		return conflict("network_mismatch", "this service serves profile "+p.Name)
	}
	if t.Action == "" {
		t.Action = "pay"
	}
	need := func(ok bool, msg string) *apiError {
		if ok {
			return nil
		}
		return bad(msg)
	}
	key := wordPattern.MatchString(t.X) && wordPattern.MatchString(t.Y)
	switch t.Action {
	case "pay", "sessionPay":
		if t.Token != p.Token.Symbol {
			return decline("unsupported_token", "only "+p.Token.Symbol+" can be spent", nil)
		}
		if _, err := t.recipient(p); err != nil {
			return err
		}
		if !amountPattern.MatchString(t.Amount) {
			return bad("amountBaseUnits must be a positive integer string")
		}
		return need(t.Action == "pay" || wordPattern.MatchString(t.SessionID), "sessionId is required")
	case "grantSession":
		if _, err := t.recipient(p); err != nil {
			return err
		}
		return need(key && amountPattern.MatchString(t.Budget) && t.ValidUntil > 0 && t.ValidUntil < 1<<48, "grantSession needs x, y, budgetBaseUnits and validUntil")
	case "revokeSession":
		return need(wordPattern.MatchString(t.SessionID), "sessionId is required")
	case "setBackup":
		return need(key && credPattern.MatchString(t.CredentialID) && len(t.Proof) <= 8192 && proofPattern.MatchString(t.Proof), "setBackup needs x, y, credentialId and proof")
	case "startRecovery":
		return need(key && credPattern.MatchString(t.CredentialID), "startRecovery needs x, y and credentialId")
	case "cancelRecovery", "finalizeRecovery":
		return nil
	}
	return bad("unknown action")
}

func (t *Terms) recipient(p aa.Profile) (common.Address, *apiError) {
	if a, ok := p.Recipients[t.Recipient]; ok {
		return a, nil
	}
	if len(t.Recipient) == 42 && common.IsHexAddress(t.Recipient) {
		return common.HexToAddress(t.Recipient), nil
	}
	return common.Address{}, bad("unknown recipient")
}

func num(s string) *big.Int { n, _ := new(big.Int).SetString(s, 10); return n } // validated by amountPattern

// callData encodes the account call. The SDK builds the same bytes independently and checks for a match.
func (t *Terms) callData(p aa.Profile, st *AccountState) ([]byte, error) {
	a := contracts.Account.ABI
	x, y := common.HexToHash(t.X), common.HexToHash(t.Y)
	to, _ := t.recipient(p)
	switch t.Action {
	case "pay":
		return a.Pack("pay", st.Epoch, p.Token.Address, to, num(t.Amount))
	case "sessionPay":
		return a.Pack("sessionPay", common.HexToHash(t.SessionID), p.Token.Address, to, num(t.Amount))
	case "grantSession":
		return a.Pack("grantSession", st.Epoch, x, y, [4]byte(a.Methods["sessionPay"].ID), p.ChainID, to, new(big.Int).SetUint64(t.ValidUntil), num(t.Budget))
	case "revokeSession":
		return a.Pack("revokeSession", st.Epoch, common.HexToHash(t.SessionID))
	case "setBackup":
		return a.Pack("setBackup", st.Epoch, x, y, common.FromHex(t.Proof))
	case "startRecovery":
		return a.Pack("startRecovery", st.Epoch, st.RecoveryNonce, x, y)
	case "cancelRecovery":
		return a.Pack("cancelRecovery", st.Epoch)
	default: // validation leaves only finalizeRecovery here
		return a.Pack("finalizeRecovery", st.Epoch, st.RecoveryNonce)
	}
}

// AccountState is read at one block. Before deployment it holds the values the account will start with.
type AccountState struct {
	Account        common.Address `json:"account"`
	Deployed       bool           `json:"deployed"`
	Balance        string         `json:"balance"`
	RemainingToday string         `json:"remainingToday"`
	DailyLimit     string         `json:"dailyLimit"`
	Epoch          uint32         `json:"epoch"`
	RecoveryNonce  uint32         `json:"recoveryNonce"`
	OwnerX         common.Hash    `json:"ownerX"`
	BackupX        common.Hash    `json:"backupX"`
	RecoveryReady  uint64         `json:"recoveryReadyAt"` // 0 when none is pending
	Block          uint64         `json:"block"`
	Time           uint64         `json:"time"`

	nonce *big.Int
}

func (s *Service) state(ctx context.Context, account common.Address) (*AccountState, error) {
	head, err := s.chain.HeaderByNumber(ctx, nil)
	if err != nil {
		return nil, err
	}
	st := &AccountState{Account: account, DailyLimit: s.p.DailyLimit, RemainingToday: s.p.DailyLimit, Block: head.Number.Uint64(), Time: head.Time}
	read := func(a contracts.Artifact, to common.Address, method string, args ...any) []any {
		if err != nil {
			return nil
		}
		var v []any
		v, err = aa.ReadAt(ctx, s.chain, head.Number, a.ABI, to, method, args...)
		return v
	}
	balance := read(contracts.Token, s.p.Token.Address, "balanceOf", account)
	nonce := read(contracts.EntryPoint, s.p.EntryPoint, "getNonce", account, new(big.Int))
	if err != nil {
		return nil, err
	}
	st.Balance, st.nonce = balance[0].(*big.Int).String(), nonce[0].(*big.Int)
	code, err := s.chain.CodeAt(ctx, account, head.Number)
	if err != nil || len(code) == 0 {
		return st, err
	}
	st.Deployed = true
	left, epoch, rn := read(contracts.Account, account, "remainingToday"), read(contracts.Account, account, "epoch"), read(contracts.Account, account, "recoveryNonce")
	owner, backup, rec := read(contracts.Account, account, "owner"), read(contracts.Account, account, "backup"), read(contracts.Account, account, "recovery")
	if err != nil {
		return nil, err
	}
	st.RemainingToday, st.Epoch, st.RecoveryNonce = left[0].(*big.Int).String(), epoch[0].(uint32), rn[0].(uint32)
	st.OwnerX, st.BackupX, st.RecoveryReady = owner[0].([32]byte), backup[0].([32]byte), rec[1].(*big.Int).Uint64()
	return st, nil
}

type sessionState struct {
	x, y       common.Hash
	recipient  common.Address
	validUntil uint64
	epoch      uint32
	revoked    bool
	left       *big.Int
}

func (s *Service) session(ctx context.Context, account common.Address, id string) (*sessionState, error) {
	in, err := contracts.Account.ABI.Pack("sessions", common.HexToHash(id))
	if err != nil {
		return nil, err
	}
	out, err := s.chain.CallContract(ctx, ethereum.CallMsg{To: &account, Data: in}, nil)
	if err != nil {
		return nil, err
	}
	var v struct {
		Key        struct{ X, Y [32]byte }
		Recipient  common.Address
		Action     [4]byte
		ValidUntil *big.Int
		Epoch      uint32
		ChainId    uint64
		Revoked    bool
		Budget     *big.Int
		Spent      *big.Int
	}
	if err := contracts.Account.ABI.UnpackIntoInterface(&v, "sessions", out); err != nil {
		return nil, err
	}
	return &sessionState{v.Key.X, v.Key.Y, v.Recipient, v.ValidUntil.Uint64(), v.Epoch, v.Revoked, new(big.Int).Sub(v.Budget, v.Spent)}, nil
}

// preflight explains likely failures before submission. The contract still enforces every rule.
func (s *Service) preflight(ctx context.Context, t *Terms, st *AccountState) (*sessionState, error) {
	if !st.Deployed && t.Action != "setBackup" && t.Action != "pay" {
		return nil, decline("not_enrolled", "finish enrollment first", nil)
	}
	var ses *sessionState
	switch t.Action {
	case "sessionPay":
		var err error
		if ses, err = s.session(ctx, st.Account, t.SessionID); err != nil {
			return nil, err
		}
		to, _ := t.recipient(s.p)
		switch {
		case ses.validUntil == 0 || ses.revoked || ses.epoch != st.Epoch:
			return nil, decline("session_inactive", "this session was revoked or never granted", nil)
		case st.Time > ses.validUntil:
			return nil, decline("session_expired", "this session has expired", nil)
		case to != ses.recipient:
			return nil, decline("session_scope", "this session may pay only "+ses.recipient.Hex(), nil)
		case num(t.Amount).Cmp(ses.left) > 0:
			return nil, decline("over_session_budget", "the amount is above the session budget", map[string]any{"remaining": ses.left.String()})
		}
	case "startRecovery", "finalizeRecovery":
		if st.BackupX == (common.Hash{}) {
			return nil, decline("no_backup", "this account has no backup credential", nil)
		}
		if t.Action == "finalizeRecovery" && st.RecoveryReady == 0 {
			return nil, decline("no_recovery", "no recovery is pending", nil)
		}
		if t.Action == "finalizeRecovery" && st.Time < st.RecoveryReady {
			return nil, decline("recovery_not_ready", "the 24 hour delay has not passed", map[string]any{"readyAt": st.RecoveryReady})
		}
	case "cancelRecovery":
		if st.RecoveryReady == 0 {
			return nil, decline("no_recovery", "no recovery is pending", nil)
		}
	}
	if t.Action == "pay" || t.Action == "sessionPay" {
		if num(t.Amount).Cmp(num(st.RemainingToday)) > 0 {
			return nil, decline("over_daily_limit", "the amount is above today's remaining allowance", map[string]any{"remaining": st.RemainingToday})
		}
		if num(t.Amount).Cmp(num(st.Balance)) > 0 {
			return nil, decline("insufficient_balance", "the account does not hold enough", map[string]any{"balance": st.Balance})
		}
	}
	return ses, nil
}
