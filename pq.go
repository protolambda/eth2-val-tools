package main

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/tyler-smith/go-bip39"
)

const (
	pqMasterKeyDomain = "Ethereum PQ seed"
	pqPurpose         = 5326
	pqCoinType        = 3600
	pqHardenedOffset  = uint64(1) << 31
	pqRoleValidator   = 0
	pqRoleBuilder     = 1
	pqXMSSSeedInfo    = "leanXMSS key"
	pqVRFSeedInfo     = "VRF key"
)

type pqNode struct {
	key       [32]byte
	chainCode [32]byte
}

func pqNodeFromHMAC(key []byte, data []byte) (out pqNode) {
	h := hmac.New(sha512.New, key)
	h.Write(data)
	i := h.Sum(nil)
	copy(out.key[:], i[:32])
	copy(out.chainCode[:], i[32:])
	return out
}

func pqMasterNode(seed []byte) (pqNode, error) {
	if len(seed) < 16 || len(seed) > 64 {
		return pqNode{}, fmt.Errorf("seed must be 16 to 64 bytes, got %d", len(seed))
	}
	return pqNodeFromHMAC([]byte(pqMasterKeyDomain), seed), nil
}

func (n pqNode) child(index uint64) (pqNode, error) {
	if index >= pqHardenedOffset {
		return pqNode{}, fmt.Errorf("index %d out of range [0, %d)", index, pqHardenedOffset)
	}
	data := make([]byte, 0, 37)
	data = append(data, 0x00)
	data = append(data, n.key[:]...)
	data = binary.BigEndian.AppendUint32(data, uint32(index+pqHardenedOffset))
	return pqNodeFromHMAC(n.chainCode[:], data), nil
}

func pqAccountPath(chainID, role, account uint64) string {
	return fmt.Sprintf("m/%d/%d/%d/%d/%d", pqPurpose, pqCoinType, chainID, role, account)
}

func pqAccountSeed(seed []byte, chainID, role, account uint64) ([32]byte, error) {
	if chainID < 1 || chainID >= pqHardenedOffset {
		return [32]byte{}, fmt.Errorf("chain ID %d out of range [1, %d)", chainID, pqHardenedOffset)
	}
	if role != pqRoleValidator && role != pqRoleBuilder {
		return [32]byte{}, fmt.Errorf("unsupported role %d", role)
	}
	node, err := pqMasterNode(seed)
	if err != nil {
		return [32]byte{}, err
	}
	for _, index := range []uint64{pqPurpose, pqCoinType, chainID, role, account} {
		node, err = node.child(index)
		if err != nil {
			return [32]byte{}, err
		}
	}
	return node.key, nil
}

func pqExpandSeed(accountSeed [32]byte, info string) (out [32]byte, err error) {
	b, err := hkdf.Expand(sha256.New, accountSeed[:], info, 32)
	if err != nil {
		return out, err
	}
	copy(out[:], b)
	return out, nil
}

func pqXMSSSeed(accountSeed [32]byte) ([32]byte, error) {
	return pqExpandSeed(accountSeed, pqXMSSSeedInfo)
}

func pqVRFSeed(accountSeed [32]byte) ([32]byte, error) {
	return pqExpandSeed(accountSeed, pqVRFSeedInfo)
}

func pqRoleFromString(role string) (uint64, error) {
	switch role {
	case "validator":
		return pqRoleValidator, nil
	case "builder":
		return pqRoleBuilder, nil
	default:
		return 0, fmt.Errorf("unknown role %q, expected validator or builder", role)
	}
}

type pqSeedsOutput struct {
	Path        string `json:"path"`
	AccountSeed string `json:"account_seed"`
	XMSSSeed    string `json:"xmss_seed"`
	VRFSeed     string `json:"vrf_seed,omitempty"`
}

func createPQSeedsCmd() *cobra.Command {
	var accountMin uint64
	var accountMax uint64

	var mnemonic string
	var passphrase string
	var chainID uint64
	var roleStr string

	var asJsonList bool

	cmd := &cobra.Command{
		Use:   "pq-seeds",
		Short: "Derive ERC-8517 post-quantum seeds (account seed, leanXMSS seed, VRF seed) for the given range of accounts. 1 json-encoded entry per line.",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			checkErr := makeCheckErr(cmd)

			role, err := pqRoleFromString(roleStr)
			checkErr(err, "bad role")

			mnemonic = strings.TrimSpace(mnemonic)
			if !bip39.IsMnemonicValid(mnemonic) {
				checkErr(errors.New("mnemonic is not valid"), "bad mnemonic")
			}
			seed := bip39.NewSeed(mnemonic, passphrase)

			if asJsonList {
				cmd.Println("[")
			}
			for i := accountMin; i < accountMax; i++ {
				path := pqAccountPath(chainID, role, i)
				accountSeed, err := pqAccountSeed(seed, chainID, role, i)
				checkErr(err, fmt.Sprintf("failed to derive account seed for path %q", path))
				xmssSeed, err := pqXMSSSeed(accountSeed)
				checkErr(err, fmt.Sprintf("failed to derive leanXMSS seed for path %q", path))

				entry := pqSeedsOutput{
					Path:        path,
					AccountSeed: "0x" + hex.EncodeToString(accountSeed[:]),
					XMSSSeed:    "0x" + hex.EncodeToString(xmssSeed[:]),
				}
				if role == pqRoleValidator {
					vrfSeed, err := pqVRFSeed(accountSeed)
					checkErr(err, fmt.Sprintf("failed to derive VRF seed for path %q", path))
					entry.VRFSeed = "0x" + hex.EncodeToString(vrfSeed[:])
				}
				jsonStr, err := json.Marshal(&entry)
				checkErr(err, "could not encode seeds to json")
				if asJsonList && i+1 < accountMax {
					jsonStr = append(jsonStr, ',')
				}
				cmd.Println(string(jsonStr))
			}
			if asJsonList {
				cmd.Println("]")
			}
		},
	}
	cmd.Flags().StringVar(&mnemonic, "mnemonic", "", "Mnemonic to derive the post-quantum seeds from.")
	cmd.Flags().StringVar(&passphrase, "passphrase", "", "Optional BIP-39 passphrase of the mnemonic.")
	cmd.Flags().Uint64Var(&chainID, "chain-id", 0, "EIP-155 chain ID (DEPOSIT_CHAIN_ID) of the network the keys are used on, e.g. 1 for mainnet.")
	cmd.Flags().StringVar(&roleStr, "role", "validator", "Role of the accounts: validator or builder. Builders have no VRF seed.")
	cmd.Flags().Uint64Var(&accountMin, "source-min", 0, "Minimum account index in HD path range (incl.)")
	cmd.Flags().Uint64Var(&accountMax, "source-max", 0, "Maximum account index in HD path range (excl.)")
	cmd.Flags().BoolVar(&asJsonList, "as-json-list", false, "If the json datas should be wrapped with brackets and separated with commas, like a json list.")
	_ = cmd.MarkFlagRequired("chain-id")

	return cmd
}
