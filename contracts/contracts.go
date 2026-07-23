// Package contracts embeds the committed contract artifacts.
package contracts

import (
	"embed"
	"encoding/json"
	"fmt"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

//go:embed artifacts/*.json
var files embed.FS

type Artifact struct {
	ABI      abi.ABI       `json:"abi"`
	Bytecode hexutil.Bytes `json:"bytecode"`
}

var (
	Account    = load("PasskeyAccount")
	Factory    = load("PasskeyAccountFactory")
	Paymaster  = load("SponsorPaymaster")
	Token      = load("TestToken")
	EntryPoint = load("EntryPoint")
)

func load(name string) Artifact {
	b, err := files.ReadFile("artifacts/" + name + ".json")
	if err != nil {
		panic(err)
	}
	var a Artifact
	if err := json.Unmarshal(b, &a); err != nil {
		panic(fmt.Errorf("artifact %s: %w", name, err))
	}
	return a
}
