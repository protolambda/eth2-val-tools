package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"golang.org/x/crypto/scrypt"
)

const (
	pqKeystoreVersion = 5
	pqKeystoreScheme  = "leanxmss"
	pqKeystoreCipher  = "aes-256-ctr"
	pqKeystoreDKLen   = 64
)

type pqKeystoreModule struct {
	Function string         `json:"function"`
	Params   map[string]any `json:"params"`
	Message  string         `json:"message"`
}

type pqKeystoreCrypto struct {
	KDF      pqKeystoreModule `json:"kdf"`
	Checksum pqKeystoreModule `json:"checksum"`
	Cipher   pqKeystoreModule `json:"cipher"`
}

type pqKeystore struct {
	Crypto      pqKeystoreCrypto `json:"crypto"`
	Description string           `json:"description"`
	Scheme      string           `json:"scheme"`
	Pubkey      string           `json:"pubkey"`
	Path        string           `json:"path"`
	UUID        string           `json:"uuid"`
	Version     int              `json:"version"`
}

func pqKeystoreParamInt(params map[string]any, name string) (int, error) {
	v, ok := params[name].(float64)
	if !ok {
		if i, ok := params[name].(int); ok {
			return i, nil
		}
		return 0, fmt.Errorf("kdf param %q is missing", name)
	}
	return int(v), nil
}

func pqKeystoreDecryptionKey(password []byte, kdf *pqKeystoreModule) ([]byte, error) {
	dklen, err := pqKeystoreParamInt(kdf.Params, "dklen")
	if err != nil {
		return nil, err
	}
	if dklen != pqKeystoreDKLen {
		return nil, fmt.Errorf("dklen must be %d, got %d", pqKeystoreDKLen, dklen)
	}
	saltHex, _ := kdf.Params["salt"].(string)
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return nil, fmt.Errorf("bad salt: %w", err)
	}
	switch kdf.Function {
	case "scrypt":
		n, err := pqKeystoreParamInt(kdf.Params, "n")
		if err != nil {
			return nil, err
		}
		r, err := pqKeystoreParamInt(kdf.Params, "r")
		if err != nil {
			return nil, err
		}
		p, err := pqKeystoreParamInt(kdf.Params, "p")
		if err != nil {
			return nil, err
		}
		return scrypt.Key(password, salt, n, r, p, pqKeystoreDKLen)
	case "pbkdf2":
		c, err := pqKeystoreParamInt(kdf.Params, "c")
		if err != nil {
			return nil, err
		}
		if prf, _ := kdf.Params["prf"].(string); prf != "hmac-sha256" {
			return nil, fmt.Errorf("unsupported prf %q", prf)
		}
		return pbkdf2.Key(sha256.New, string(password), salt, c, pqKeystoreDKLen)
	default:
		return nil, fmt.Errorf("unsupported kdf %q", kdf.Function)
	}
}

func pqKeystoreAES256CTR(key, iv, in []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(in))
	cipher.NewCTR(block, iv).XORKeyStream(out, in)
	return out, nil
}

func pqKeystoreChecksum(decryptionKey, cipherMessage []byte) string {
	h := sha256.New()
	h.Write(decryptionKey[32:64])
	h.Write(cipherMessage)
	return hex.EncodeToString(h.Sum(nil))
}

func encryptPQKeystore(accountSeed [32]byte, password []byte, kdf pqKeystoreModule, iv []byte, pubkey [32]byte, path string, id uuid.UUID, description string) (*pqKeystore, error) {
	if len(iv) != aes.BlockSize {
		return nil, fmt.Errorf("iv must be %d bytes", aes.BlockSize)
	}
	dk, err := pqKeystoreDecryptionKey(password, &kdf)
	if err != nil {
		return nil, err
	}
	cipherMessage, err := pqKeystoreAES256CTR(dk[:32], iv, accountSeed[:])
	if err != nil {
		return nil, err
	}
	return &pqKeystore{
		Crypto: pqKeystoreCrypto{
			KDF:      kdf,
			Checksum: pqKeystoreModule{Function: "sha256", Params: map[string]any{}, Message: pqKeystoreChecksum(dk, cipherMessage)},
			Cipher:   pqKeystoreModule{Function: pqKeystoreCipher, Params: map[string]any{"iv": hex.EncodeToString(iv)}, Message: hex.EncodeToString(cipherMessage)},
		},
		Description: description,
		Scheme:      pqKeystoreScheme,
		Pubkey:      hex.EncodeToString(pubkey[:]),
		Path:        path,
		UUID:        id.String(),
		Version:     pqKeystoreVersion,
	}, nil
}

func decryptPQKeystore(data []byte, password []byte) (accountSeed [32]byte, err error) {
	var ks pqKeystore
	if err := json.Unmarshal(data, &ks); err != nil {
		return accountSeed, err
	}
	if ks.Version != pqKeystoreVersion {
		return accountSeed, fmt.Errorf("unsupported keystore version %d", ks.Version)
	}
	if ks.Scheme != pqKeystoreScheme {
		return accountSeed, fmt.Errorf("unknown scheme %q", ks.Scheme)
	}
	if ks.Crypto.Cipher.Function != pqKeystoreCipher {
		return accountSeed, fmt.Errorf("unsupported cipher %q", ks.Crypto.Cipher.Function)
	}
	dk, err := pqKeystoreDecryptionKey(password, &ks.Crypto.KDF)
	if err != nil {
		return accountSeed, err
	}
	cipherMessage, err := hex.DecodeString(ks.Crypto.Cipher.Message)
	if err != nil || len(cipherMessage) != 32 {
		return accountSeed, errors.New("bad cipher message")
	}
	if pqKeystoreChecksum(dk, cipherMessage) != ks.Crypto.Checksum.Message {
		return accountSeed, errors.New("invalid password")
	}
	ivHex, _ := ks.Crypto.Cipher.Params["iv"].(string)
	iv, err := hex.DecodeString(ivHex)
	if err != nil || len(iv) != aes.BlockSize {
		return accountSeed, errors.New("bad iv")
	}
	secret, err := pqKeystoreAES256CTR(dk[:32], iv, cipherMessage)
	if err != nil {
		return accountSeed, err
	}
	copy(accountSeed[:], secret)
	xmssSeed, err := pqXMSSSeed(accountSeed)
	if err != nil {
		return accountSeed, err
	}
	pubkey, err := pqXMSSPubkey(xmssSeed)
	if err != nil {
		return accountSeed, err
	}
	if !bytes.EqualFold([]byte(hex.EncodeToString(pubkey[:])), []byte(ks.Pubkey)) {
		return accountSeed, errors.New("the public key of the decrypted seed is not the keystore's")
	}
	return accountSeed, nil
}

func newPQKeystore(accountSeed [32]byte, password string, insecure bool, pubkey [32]byte, path string) (*pqKeystore, error) {
	var salt [32]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	var iv [aes.BlockSize]byte
	if _, err := rand.Read(iv[:]); err != nil {
		return nil, err
	}
	c := 262144
	if insecure {
		c = 2
	}
	kdf := pqKeystoreModule{
		Function: "pbkdf2",
		Params:   map[string]any{"dklen": pqKeystoreDKLen, "c": c, "prf": "hmac-sha256", "salt": hex.EncodeToString(salt[:])},
		Message:  "",
	}
	return encryptPQKeystore(accountSeed, []byte(password), kdf, iv[:], pubkey, path, uuid.New(), "0x"+hex.EncodeToString(pubkey[:]))
}
