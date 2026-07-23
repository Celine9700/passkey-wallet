package contracts_test

import (
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
)

// packSig encodes a call to a function the account does not have.
func packSig(t testing.TB, sig string, args ...any) []byte {
	t.Helper()
	var in abi.Arguments
	list := strings.TrimSuffix(sig[strings.Index(sig, "(")+1:], ")")
	for _, name := range strings.Split(list, ",") {
		ty, err := abi.NewType(name, "", nil)
		must(t, err)
		in = append(in, abi.Argument{Type: ty})
	}
	b, err := in.Pack(args...)
	must(t, err)
	return append(keccak([]byte(sig))[:4], b...)
}
