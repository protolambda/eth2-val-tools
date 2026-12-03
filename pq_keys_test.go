package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/tyler-smith/go-bip39"
	leanpq "leanvm.org/go"
)

const (
	pqKeystoreTestPassword = "7465737470617373776f7264f09f9491"
	pqKeystoreTestSalt     = "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
	pqKeystoreTestIV       = "264daa3f303d7259501c93d997d84fe6"
	pqKeystoreTestSecret   = "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1"
	pqKeystoreTestPubkey   = "9023e9124c4c6a0af5f47af8c4d042dcb93c2341654d727c3d8ec48199d05b04"
)

func TestPQKeystoreVectors(t *testing.T) {
	cases := []struct {
		name     string
		kdf      pqKeystoreModule
		id       string
		checksum string
		cipher   string
	}{
		{
			name: "scrypt",
			kdf: pqKeystoreModule{Function: "scrypt", Params: map[string]any{
				"dklen": 64, "n": 262144, "p": 1, "r": 8, "salt": pqKeystoreTestSalt,
			}},
			id:       "8c5b9f4a-2f0e-4b6d-9a3c-1e7d5f2b8a60",
			checksum: "beacf7fc11c7cc9d51031d749e111ba5fcbd0d7afc7e4bac9d071b4deb3a1003",
			cipher:   "418939abcc4966a0a8e8a9963704429ba647c66579fe594b08964fa5dbce5fb2",
		},
		{
			name: "pbkdf2",
			kdf: pqKeystoreModule{Function: "pbkdf2", Params: map[string]any{
				"dklen": 64, "c": 262144, "prf": "hmac-sha256", "salt": pqKeystoreTestSalt,
			}},
			id:       "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
			checksum: "a205b2c54f55e442302f1b9757abdb17e218c19ec0c507c15bcaea08022c0168",
			cipher:   "8e4864769eed6c16d233a8f0a3ae8b273d0369f9acc79a562d171ab1b132e1b8",
		},
	}
	password := mustHex(t, pqKeystoreTestPassword)
	secret := [32]byte(mustHex(t, pqKeystoreTestSecret))
	pubkey := [32]byte(mustHex(t, pqKeystoreTestPubkey))
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			keystore, err := encryptPQKeystore(secret, password, c.kdf, mustHex(t, pqKeystoreTestIV), pubkey, "m/5326/3600/1/0/0", uuid.MustParse(c.id), "")
			if err != nil {
				t.Fatal(err)
			}
			if keystore.Crypto.Checksum.Message != c.checksum {
				t.Fatalf("checksum: got %s, want %s", keystore.Crypto.Checksum.Message, c.checksum)
			}
			if keystore.Crypto.Cipher.Message != c.cipher {
				t.Fatalf("cipher message: got %s, want %s", keystore.Crypto.Cipher.Message, c.cipher)
			}
			if keystore.Version != 5 || keystore.Scheme != "leanxmss" || keystore.Pubkey != pqKeystoreTestPubkey || keystore.UUID != c.id {
				t.Fatalf("unexpected keystore fields: %+v", keystore)
			}
			dat, err := json.Marshal(keystore)
			if err != nil {
				t.Fatal(err)
			}
			got, err := decryptPQKeystore(dat, password)
			if err != nil {
				t.Fatal(err)
			}
			if got != secret {
				t.Fatalf("decrypted %x, want %x", got, secret)
			}
			if _, err := decryptPQKeystore(dat, []byte("wrong")); err == nil {
				t.Fatal("expected a wrong password to be refused")
			}
			keystore.Pubkey = "00" + keystore.Pubkey[2:]
			dat, _ = json.Marshal(keystore)
			if _, err := decryptPQKeystore(dat, password); err == nil {
				t.Fatal("expected a keystore with another public key to be refused")
			}
		})
	}
}

func TestPQVRFTree(t *testing.T) {
	seed := [32]byte(mustHex(t, "543fc5a4d86e79a434e9741770f7ee17c25bdc31be8d61436d7f9836538b03df"))
	if got := pqVRFNode(seed, 18, 1); hex.EncodeToString(got[:]) != "7bfa822fd12d715cc63754b628b6c9f8009f02269aa8802a9706968ef67bd679" {
		t.Fatalf("node %x differs from the pinned vector", got)
	}

	seed = [32]byte(mustHex(t, "daf88216f203768b2b7f5ad1f660622ceed2a74e2d39c80adba2319fb494b341"))
	const depth = 12
	root, siblings := pqVRFState(seed, depth)
	if root != pqVRFNode(seed, depth, 0) {
		t.Fatal("the root of the state is not the root of the tree")
	}
	if hex.EncodeToString(siblings[0][:]) != "1955c637993693316c9b8196059d3addc739eb3c8975a4df43f91de27364852f" {
		t.Fatalf("unexpected sibling of leaf 0: %x", siblings[0])
	}
	record := pqVRFStateRecord(root, siblings)
	if len(record) != 36+32*depth || !bytes.Equal(record[:32], root[:]) || !bytes.Equal(record[32:36], make([]byte, 4)) || !bytes.Equal(record[36:68], siblings[0][:]) {
		t.Fatal("unexpected state record")
	}
	if pqVRFStateSize != 1028 {
		t.Fatalf("state size %d", pqVRFStateSize)
	}
}

func TestGeneratePQKeys(t *testing.T) {
	seed := bip39.NewSeed(pqTestMnemonic, "TREZOR")
	out := t.TempDir()
	cfg := &pqKeysConfig{
		seed: seed, chainID: 1, role: pqRoleValidator, accountMin: 0, accountMax: 2,
		outLoc: out, vrf: true, vrfDepth: 8, keystores: true, xmssCache: true, insecure: true, maxParallel: 2,
		log: func(string, ...any) {},
	}
	if err := generatePQKeys(cfg); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(out, pqKeyFileBase(seed, 1, pqRoleValidator))
	keys, err := os.ReadFile(base + ".bin")
	if err != nil {
		t.Fatal(err)
	}
	states, err := os.ReadFile(base + ".vrf")
	if err != nil {
		t.Fatal(err)
	}
	stateSize := 36 + 32*8
	if len(keys) != 2*64 || len(states) != 2*stateSize {
		t.Fatalf("unexpected file sizes %d and %d", len(keys), len(states))
	}
	if hex.EncodeToString(keys[:32]) != pqKeystoreTestPubkey {
		t.Fatalf("unexpected public key %x", keys[:32])
	}
	vrfSeed := [32]byte(mustHex(t, "e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42"))
	if root := pqVRFNode(vrfSeed, 8, 0); !bytes.Equal(keys[32:64], root[:]) || !bytes.Equal(states[:32], root[:]) {
		t.Fatalf("unexpected vrf root %x", keys[32:64])
	}

	caches, err := os.ReadFile(base + ".xmss")
	if err != nil {
		t.Fatal(err)
	}
	if len(caches) != 2*pqXMSSCacheSize {
		t.Fatalf("unexpected tree cache file of %d bytes", len(caches))
	}
	xmssSeed := [32]byte(mustHex(t, "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e"))
	cached, err := leanpq.XmssSecretKeyFromCacheBytes(xmssSeed, [32]byte(keys[:32]), caches[:pqXMSSCacheSize])
	if err != nil {
		t.Fatalf("the tree cache does not load: %v", err)
	}
	cached.Close()

	pubHex := "0x" + pqKeystoreTestPubkey
	keystore, err := os.ReadFile(filepath.Join(out, "keys", pubHex, "voting-keystore.json"))
	if err != nil {
		t.Fatal(err)
	}
	password, err := os.ReadFile(filepath.Join(out, "secrets", pubHex))
	if err != nil {
		t.Fatal(err)
	}
	accountSeed, err := decryptPQKeystore(keystore, password)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(accountSeed[:]) != pqKeystoreTestSecret {
		t.Fatalf("unexpected account seed %x", accountSeed)
	}
	var parsed pqKeystore
	if err := json.Unmarshal(keystore, &parsed); err != nil || parsed.Path != "m/5326/3600/1/0/0" {
		t.Fatalf("unexpected keystore path %q (%v)", parsed.Path, err)
	}

	marked := bytes.Clone(states)
	marked[stateSize] ^= 0xff
	if err := os.WriteFile(base+".vrf", marked, 0644); err != nil {
		t.Fatal(err)
	}
	cfg.accountMax = 3
	if err := generatePQKeys(cfg); err != nil {
		t.Fatal(err)
	}
	keys, _ = os.ReadFile(base + ".bin")
	after, _ := os.ReadFile(filepath.Join(out, "keys", pubHex, "voting-keystore.json"))
	if len(keys) != 3*64 || keys[64+32] != marked[stateSize] || !bytes.Equal(after, keystore) {
		t.Fatal("expected finished keys to be kept on a second run")
	}

	builders := &pqKeysConfig{
		seed: seed, chainID: 1, role: pqRoleBuilder, accountMin: 0, accountMax: 1,
		outLoc: out, vrf: true, vrfDepth: 8, keystores: false, maxParallel: 1,
		log: func(string, ...any) {},
	}
	if err := generatePQKeys(builders); err != nil {
		t.Fatal(err)
	}
	builderBase := filepath.Join(out, pqKeyFileBase(seed, 1, pqRoleBuilder))
	if _, err := os.Stat(builderBase + ".vrf"); !os.IsNotExist(err) {
		t.Fatal("expected no vrf states for builders")
	}
	if keys, _ := os.ReadFile(builderBase + ".bin"); len(keys) != 64 || !bytes.Equal(keys[32:], make([]byte, 32)) {
		t.Fatalf("unexpected builder key file of %d bytes", len(keys))
	}
}
