package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ethereum/go-ethereum/common"
	_ "modernc.org/sqlite"

	"passkeywallet/internal/aa"
)

// Funds can still move while an operation is approved, submitted, unknown or included.
const (
	Prepared  = "prepared"
	Approved  = "approved"
	Submitted = "submitted"
	Unknown   = "unknown"
	Included  = "included"
	Confirmed = "confirmed"
	Failed    = "failed"
	Expired   = "expired"
)

func unresolved(state string) bool {
	return state == Approved || state == Submitted || state == Unknown || state == Included
}

const schema = `
CREATE TABLE IF NOT EXISTS credentials (
  tenant TEXT NOT NULL, chain_id INTEGER NOT NULL, credential_id TEXT NOT NULL,
  account TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('owner','backup','pending')),
  x TEXT NOT NULL, y TEXT NOT NULL,
  PRIMARY KEY (tenant, chain_id, credential_id),
  UNIQUE (tenant, chain_id, account, role)
) STRICT;
CREATE TABLE IF NOT EXISTS tokens (
  hash TEXT PRIMARY KEY, tenant TEXT NOT NULL, chain_id INTEGER NOT NULL, account TEXT NOT NULL,
  credential_id TEXT NOT NULL, expires INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS operations (
  tenant TEXT NOT NULL, chain_id INTEGER NOT NULL, account TEXT NOT NULL, request_id TEXT NOT NULL,
  terms_hash TEXT NOT NULL, terms TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('prepared','approved','submitted','unknown','included','confirmed','failed','expired')),
  reason TEXT NOT NULL DEFAULT '',
  entry_point TEXT NOT NULL, nonce TEXT NOT NULL, op_hash TEXT NOT NULL UNIQUE, quote TEXT NOT NULL,
  quote_id TEXT NOT NULL, valid_until INTEGER NOT NULL, from_block INTEGER NOT NULL,
  tx_hash TEXT NOT NULL DEFAULT '', block_number INTEGER NOT NULL DEFAULT 0, updated INTEGER NOT NULL,
  PRIMARY KEY (tenant, chain_id, account, request_id)
) STRICT;
-- The database itself refuses a second operation while the first one is unresolved.
CREATE UNIQUE INDEX IF NOT EXISTS one_unresolved ON operations (tenant, chain_id, account)
  WHERE state IN ('approved','submitted','unknown','included');
CREATE TABLE IF NOT EXISTS disclosures (
  tenant TEXT NOT NULL, chain_id INTEGER NOT NULL, account TEXT NOT NULL, request_id TEXT NOT NULL, claim TEXT NOT NULL,
  PRIMARY KEY (tenant, chain_id, account, request_id, claim)
) STRICT;`

type store struct {
	db    *sql.DB
	chain uint64
}

func openStore(path string, chain uint64) (*store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	// An approved row survived a restart without a recorded reply from the bundler.
	if _, err := db.Exec(`UPDATE operations SET state='unknown', reason='service restarted during submission' WHERE state='approved'`); err != nil {
		db.Close()
		return nil, err
	}
	return &store{db, chain}, nil
}

// identity describes the caller. Every query checks the full identity and the chain.
type identity struct {
	tenant  string
	account common.Address
}

type credential struct {
	id      string
	account common.Address
	role    string
	x, y    common.Hash
}

func (s *store) credentialByID(ctx context.Context, tenant, id string) (*credential, error) {
	return scanCredential(s.db.QueryRowContext(ctx, `SELECT credential_id, account, role, x, y FROM credentials WHERE tenant=? AND chain_id=? AND credential_id=?`, tenant, s.chain, id))
}

func (s *store) credentialByRole(ctx context.Context, who identity, role string) (*credential, error) {
	return scanCredential(s.db.QueryRowContext(ctx, `SELECT credential_id, account, role, x, y FROM credentials WHERE tenant=? AND chain_id=? AND account=? AND role=?`, who.tenant, s.chain, who.account.Hex(), role))
}

func scanCredential(r *sql.Row) (*credential, error) {
	var c credential
	var account, x, y string
	err := r.Scan(&c.id, &account, &c.role, &x, &y)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	c.account, c.x, c.y = common.HexToAddress(account), common.HexToHash(x), common.HexToHash(y)
	return &c, err
}

// addOwner registers a new account and returns false if the credential or account already exists.
func (s *store) addOwner(ctx context.Context, who identity, c credential) (bool, error) {
	r, err := s.db.ExecContext(ctx, `INSERT INTO credentials (tenant, chain_id, credential_id, account, role, x, y) VALUES (?,?,?,?,'owner',?,?) ON CONFLICT DO NOTHING`,
		who.tenant, s.chain, c.id, who.account.Hex(), c.x.Hex(), c.y.Hex())
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

func (s *store) addToken(ctx context.Context, who identity, hash, credentialID string, expires time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO tokens (hash, tenant, chain_id, account, credential_id, expires) VALUES (?,?,?,?,?,?)`,
		hash, who.tenant, s.chain, who.account.Hex(), credentialID, expires.Unix())
	return err
}

func (s *store) byToken(ctx context.Context, hash string) (identity, bool, error) {
	var who identity
	var account string
	err := s.db.QueryRowContext(ctx, `SELECT tenant, account FROM tokens WHERE hash=? AND chain_id=? AND expires>?`, hash, s.chain, time.Now().Unix()).Scan(&who.tenant, &account)
	if errors.Is(err, sql.ErrNoRows) {
		return who, false, nil
	}
	who.account = common.HexToAddress(account)
	return who, err == nil, err
}

// quote holds the saved offer and the unsigned operation.
type quote struct {
	Op            aa.UserOp `json:"userOp"`
	Epoch         uint32    `json:"epoch"`
	RecoveryNonce uint32    `json:"recoveryNonce"`
	Sponsor       string    `json:"sponsor"`
	SponsorMax    string    `json:"sponsorMaxCostWei"`
}

type operation struct {
	who        identity
	requestID  string
	termsHash  string
	terms      Terms
	state      string
	reason     string
	entryPoint common.Address
	nonce      string // decimal
	opHash     common.Hash
	quote      quote
	quoteID    string
	validUntil uint64
	fromBlock  uint64
	txHash     string
	block      uint64
	updated    int64
}

const opColumns = `tenant, account, request_id, terms_hash, terms, state, reason, entry_point, nonce, op_hash, quote, quote_id, valid_until, from_block, tx_hash, block_number, updated`

func scanOp(r *sql.Row) (*operation, error) {
	var o operation
	var account, terms, ep, hash, q string
	err := r.Scan(&o.who.tenant, &account, &o.requestID, &o.termsHash, &terms, &o.state, &o.reason, &ep, &o.nonce, &hash, &q, &o.quoteID, &o.validUntil, &o.fromBlock, &o.txHash, &o.block, &o.updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	o.who.account, o.entryPoint, o.opHash = common.HexToAddress(account), common.HexToAddress(ep), common.HexToHash(hash)
	return &o, errors.Join(json.Unmarshal([]byte(terms), &o.terms), json.Unmarshal([]byte(q), &o.quote))
}

func (s *store) op(ctx context.Context, who identity, requestID string) (*operation, error) {
	return scanOp(s.db.QueryRowContext(ctx, `SELECT `+opColumns+` FROM operations WHERE tenant=? AND chain_id=? AND account=? AND request_id=?`, who.tenant, s.chain, who.account.Hex(), requestID))
}

func (s *store) unresolvedOp(ctx context.Context, who identity) (*operation, error) {
	return scanOp(s.db.QueryRowContext(ctx, `SELECT `+opColumns+` FROM operations WHERE tenant=? AND chain_id=? AND account=? AND state IN ('approved','submitted','unknown','included')`, who.tenant, s.chain, who.account.Hex()))
}

// saveQuote inserts a request or refreshes its quote. It returns false if the terms
// changed or the operation already moved past the prepared state.
func (s *store) saveQuote(ctx context.Context, o *operation) (bool, error) {
	terms, err := json.Marshal(o.terms)
	if err != nil {
		return false, err
	}
	q, err := json.Marshal(o.quote)
	if err != nil {
		return false, err
	}
	r, err := s.db.ExecContext(ctx, `INSERT INTO operations
	  (tenant, chain_id, account, request_id, terms_hash, terms, state, entry_point, nonce, op_hash, quote, quote_id, valid_until, from_block, updated)
	  VALUES (?,?,?,?,?,?,'prepared',?,?,?,?,?,?,?,?)
	  ON CONFLICT (tenant, chain_id, account, request_id) DO UPDATE SET
	    nonce=excluded.nonce, op_hash=excluded.op_hash, quote=excluded.quote, quote_id=excluded.quote_id,
	    valid_until=excluded.valid_until, from_block=excluded.from_block, updated=excluded.updated
	  WHERE operations.state='prepared' AND operations.terms_hash=excluded.terms_hash`,
		o.who.tenant, s.chain, o.who.account.Hex(), o.requestID, o.termsHash, string(terms), o.entryPoint.Hex(), o.nonce, o.opHash.Hex(),
		string(q), o.quoteID, o.validUntil, o.fromBlock, time.Now().Unix())
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

// approve commits the intent to submit. Exactly one caller wins, and only for the quote the user saw.
func (s *store) approve(ctx context.Context, o *operation, quoteID string) (bool, error) {
	r, err := s.db.ExecContext(ctx, `UPDATE OR IGNORE operations SET state='approved', updated=? WHERE tenant=? AND chain_id=? AND account=? AND request_id=? AND state='prepared' AND quote_id=?`,
		time.Now().Unix(), o.who.tenant, s.chain, o.who.account.Hex(), o.requestID, quoteID)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

// move updates the row only if its state still matches what we read. When a key
// change is confirmed, update the credential directory in the same transaction.
func (s *store) move(ctx context.Context, o *operation, state, reason, txHash string, block uint64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r, err := tx.ExecContext(ctx, `UPDATE operations SET state=?, reason=?, tx_hash=?, block_number=?, updated=? WHERE op_hash=? AND state=?`,
		state, reason, txHash, block, time.Now().Unix(), o.opHash.Hex(), o.state)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if n == 1 && state == Confirmed {
		if err := s.applyKeys(ctx, tx, o); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *store) applyKeys(ctx context.Context, tx *sql.Tx, o *operation) error {
	key := []any{o.who.tenant, s.chain, o.who.account.Hex()}
	const where = ` WHERE tenant=? AND chain_id=? AND account=?`
	put := func(role string) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM credentials`+where+` AND (role=? OR credential_id=?)`, append(key, role, o.terms.CredentialID)...); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO credentials (tenant, chain_id, account, credential_id, role, x, y) VALUES (?,?,?,?,?,?,?) ON CONFLICT DO NOTHING`,
			append(key, o.terms.CredentialID, role, o.terms.X, o.terms.Y)...)
		return err
	}
	switch o.terms.Action {
	case "setBackup":
		if err := put("backup"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM credentials`+where+` AND role='pending'`, key...)
		return err
	case "startRecovery":
		return put("pending")
	case "cancelRecovery":
		_, err := tx.ExecContext(ctx, `DELETE FROM credentials`+where+` AND role='pending'`, key...)
		return err
	case "finalizeRecovery": // revoke service access for the lost credential
		for _, q := range []string{
			`DELETE FROM tokens` + where + ` AND credential_id IN (SELECT credential_id FROM credentials WHERE role='owner' AND tenant=tokens.tenant AND chain_id=tokens.chain_id AND account=tokens.account)`,
			`DELETE FROM credentials` + where + ` AND role='owner'`,
			`UPDATE credentials SET role='owner'` + where + ` AND role='pending'`,
		} {
			if _, err := tx.ExecContext(ctx, q, key...); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *store) disclose(ctx context.Context, who identity, requestID, claim string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO disclosures (tenant, chain_id, account, request_id, claim) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING`, who.tenant, s.chain, who.account.Hex(), requestID, claim)
	return err
}
