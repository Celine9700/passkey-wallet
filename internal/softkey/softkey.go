// Package softkey simulates a WebAuthn authenticator for tests and the demo.
// It signs authenticatorData || SHA-256(clientDataJSON) with P-256.
package softkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"

	"passkeywallet/internal/aa"
)

type Passkey struct {
	Key  *ecdsa.PrivateKey
	ID   string // base64url credential id
	RpID string
	// Origin, Flags, Type and KeepHigh let tests produce assertions a correct browser would not.
	Origin   string
	Flags    byte // 0x01 user present, 0x04 user verified
	Type     string
	KeepHigh bool // leave s in the upper half
	count    uint32
}

func New(rpID, origin string) *Passkey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &Passkey{Key: k, ID: base64.RawURLEncoding.EncodeToString(id), RpID: rpID, Origin: origin, Flags: 0x05, Type: "webauthn.get"}
}

func (p *Passkey) XY() (x, y common.Hash) {
	return common.BigToHash(p.Key.X), common.BigToHash(p.Key.Y)
}

// Sign returns an ABI-encoded assertion for a 32-byte challenge.
func (p *Passkey) Sign(challenge common.Hash) []byte {
	p.count++
	rp := sha256.Sum256([]byte(p.RpID))
	authData := binary.BigEndian.AppendUint32(append(rp[:], p.Flags), p.count)
	client := []byte(fmt.Sprintf(`{"type":%q,"challenge":%q,"origin":%q,"crossOrigin":false}`,
		p.Type, base64.RawURLEncoding.EncodeToString(challenge[:]), p.Origin))
	ch := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, authData...), ch[:]...))
	r, s := p.raw(digest[:])
	out, err := aa.EncodeAssertion(r, s, bytes.Index(client, []byte(`"challenge":`)), bytes.Index(client, []byte(`"type":`)), authData, client)
	if err != nil {
		panic(err)
	}
	return out
}

// SignSession matches WebCrypto by signing SHA-256(challenge) with ECDSA and returning 64 bytes.
func (p *Passkey) SignSession(challenge common.Hash) []byte {
	d := sha256.Sum256(challenge[:])
	r, s := p.raw(d[:])
	return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
}

func (p *Passkey) raw(digest []byte) (r, s *big.Int) {
	r, s, err := ecdsa.Sign(rand.Reader, p.Key, digest)
	if err != nil {
		panic(err)
	}
	n := elliptic.P256().Params().N
	high := s.Cmp(new(big.Int).Rsh(n, 1)) > 0
	if high != p.KeepHigh {
		s = new(big.Int).Sub(n, s)
	}
	return r, s
}
