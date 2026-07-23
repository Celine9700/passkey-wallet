package harness

import (
	"encoding/base64"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

func decode64(s string) (common.Hash, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return common.BytesToHash(b), err
}

// SessionID is PasskeyAccount.sessionId.
func SessionID(x, y common.Hash) string { return crypto.Keccak256Hash(x[:], y[:]).Hex() }
