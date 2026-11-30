package main

import (
	"encoding/hex"
	"testing"

	"github.com/tyler-smith/go-bip39"
)

const pqTestMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPQSeedVectors(t *testing.T) {
	mnemonicSeed := bip39.NewSeed(pqTestMnemonic, "TREZOR")
	rawSeed := mustHex(t, "3141592653589793238462643383279502884197169399375105820974944592")

	cases := []struct {
		name        string
		seed        []byte
		chainID     uint64
		role        uint64
		account     uint64
		path        string
		accountSeed string
		xmssSeed    string
		vrfSeed     string
	}{
		{
			name: "mainnet validator 0", seed: mnemonicSeed, chainID: 1, role: pqRoleValidator, account: 0,
			path:        "m/5326/3600/1/0/0",
			accountSeed: "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1",
			xmssSeed:    "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e",
			vrfSeed:     "e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42",
		},
		{
			name: "mainnet validator 1", seed: mnemonicSeed, chainID: 1, role: pqRoleValidator, account: 1,
			path:        "m/5326/3600/1/0/1",
			accountSeed: "6f2f82f43e691d722ec3b2c3c6acd4e27e171089c32147e5b9287d18be9c34c1",
			xmssSeed:    "635f163bd9e56ed4bfd6728a222848d9b165dc239f14addaa92f0831549555bb",
			vrfSeed:     "8d3511f06d95a8e1a6ec04693bb5ad23c6315981472872529f70ef95795f528b",
		},
		{
			name: "mainnet builder 0", seed: mnemonicSeed, chainID: 1, role: pqRoleBuilder, account: 0,
			path:        "m/5326/3600/1/1/0",
			accountSeed: "c7e588290de2bacb01c12a2fdab2e5cb7d92d3eaa0ca7dd4964cc5dadc0004c6",
			xmssSeed:    "00d635c0a0c0ff0790158dde24c629ccfdf0e91ee5d3d871fc902a470b68c203",
		},
		{
			name: "hoodi validator 0", seed: mnemonicSeed, chainID: 560048, role: pqRoleValidator, account: 0,
			path:        "m/5326/3600/560048/0/0",
			accountSeed: "0c605f1757ec93579bd21b36fc405485831805b12c83f7192a6d8e2e2288f029",
			xmssSeed:    "0e3230b57757ab5f11b934431ddf1e487ef36d66bbd334b00aec0e70f95345ea",
			vrfSeed:     "170aed89e7a5927d5d51f4879f26c35f20fc09fdc4d921bae4e9decd336b8e53",
		},
		{
			name: "largest chain ID and account", seed: rawSeed, chainID: 2147483647, role: pqRoleValidator, account: 2147483647,
			path:        "m/5326/3600/2147483647/0/2147483647",
			accountSeed: "467efb6bfc0ee03abf8895395464b3b44600de04dd19d1454ca105ddccc3d0c6",
			xmssSeed:    "3379ba16de185155bdb07f291453a6bd7892c2ec2bd18ee4133d849a38b29ca6",
			vrfSeed:     "44c79c2244df1d8e6b4b30393e223681ed1e6f60c8d74640a63dcd7841b49ca6",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := pqAccountPath(c.chainID, c.role, c.account); got != c.path {
				t.Fatalf("path: got %s, want %s", got, c.path)
			}
			accountSeed, err := pqAccountSeed(c.seed, c.chainID, c.role, c.account)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(accountSeed[:]); got != c.accountSeed {
				t.Fatalf("account seed: got %s, want %s", got, c.accountSeed)
			}
			xmssSeed, err := pqXMSSSeed(accountSeed)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(xmssSeed[:]); got != c.xmssSeed {
				t.Fatalf("xmss seed: got %s, want %s", got, c.xmssSeed)
			}
			if c.vrfSeed == "" {
				return
			}
			vrfSeed, err := pqVRFSeed(accountSeed)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(vrfSeed[:]); got != c.vrfSeed {
				t.Fatalf("vrf seed: got %s, want %s", got, c.vrfSeed)
			}
		})
	}
}

func TestPQMasterNodeVectors(t *testing.T) {
	cases := []struct {
		seed      []byte
		key       string
		chainCode string
	}{
		{
			seed:      bip39.NewSeed(pqTestMnemonic, "TREZOR"),
			key:       "677bd6e9a2326115c3ab6bba3b781135e055220703b4049b3a68f3b44e3bc6ce",
			chainCode: "608452b43eb5cffb4c40cad053235bd7daae1dcab03c53ccdfea69a7e92982ce",
		},
		{
			seed:      mustHex(t, "3141592653589793238462643383279502884197169399375105820974944592"),
			key:       "4c6871abf495324e1cc4cf7822d24dcfca7e268cd86fb81c79447a3bfe33d433",
			chainCode: "3f1a9d39e9ecb890cc8f41786055e60eef457d02d00c3f330379057556eb5965",
		},
	}
	for _, c := range cases {
		node, err := pqMasterNode(c.seed)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(node.key[:]); got != c.key {
			t.Fatalf("master key: got %s, want %s", got, c.key)
		}
		if got := hex.EncodeToString(node.chainCode[:]); got != c.chainCode {
			t.Fatalf("master chain code: got %s, want %s", got, c.chainCode)
		}
	}
}

func TestPQRejectsOutOfRange(t *testing.T) {
	seed := make([]byte, 32)
	if _, err := pqMasterNode(make([]byte, 15)); err == nil {
		t.Fatal("expected short seed to be refused")
	}
	if _, err := pqMasterNode(make([]byte, 65)); err == nil {
		t.Fatal("expected long seed to be refused")
	}
	if _, err := pqAccountSeed(seed, 0, pqRoleValidator, 0); err == nil {
		t.Fatal("expected chain ID 0 to be refused")
	}
	if _, err := pqAccountSeed(seed, pqHardenedOffset, pqRoleValidator, 0); err == nil {
		t.Fatal("expected chain ID 2**31 to be refused")
	}
	if _, err := pqAccountSeed(seed, 1, 2, 0); err == nil {
		t.Fatal("expected unknown role to be refused")
	}
	if _, err := pqAccountSeed(seed, 1, pqRoleValidator, pqHardenedOffset); err == nil {
		t.Fatal("expected account 2**31 to be refused")
	}
}
