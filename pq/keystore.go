package pq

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
	keystoreVersion = 5
	keystoreScheme  = "leanxmss"
	keystoreCipher  = "aes-256-ctr"
	keystoreDKLen   = 64
)

type keystoreModule struct {
	Function string         `json:"function"`
	Params   map[string]any `json:"params"`
	Message  string         `json:"message"`
}

type keystoreCrypto struct {
	KDF      keystoreModule `json:"kdf"`
	Checksum keystoreModule `json:"checksum"`
	Cipher   keystoreModule `json:"cipher"`
}

type keystore struct {
	Crypto      keystoreCrypto `json:"crypto"`
	Description string         `json:"description"`
	Scheme      string         `json:"scheme"`
	Pubkey      string         `json:"pubkey"`
	Path        string         `json:"path"`
	UUID        string         `json:"uuid"`
	Version     int            `json:"version"`
}

func keystoreParamInt(params map[string]any, name string) (int, error) {
	v, ok := params[name].(float64)
	if !ok {
		if i, ok := params[name].(int); ok {
			return i, nil
		}
		return 0, fmt.Errorf("kdf param %q is missing", name)
	}
	return int(v), nil
}

func keystoreDecryptionKey(password []byte, kdf *keystoreModule) ([]byte, error) {
	dklen, err := keystoreParamInt(kdf.Params, "dklen")
	if err != nil {
		return nil, err
	}
	if dklen != keystoreDKLen {
		return nil, fmt.Errorf("dklen must be %d, got %d", keystoreDKLen, dklen)
	}
	saltHex, _ := kdf.Params["salt"].(string)
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return nil, fmt.Errorf("bad salt: %w", err)
	}
	switch kdf.Function {
	case "scrypt":
		n, err := keystoreParamInt(kdf.Params, "n")
		if err != nil {
			return nil, err
		}
		r, err := keystoreParamInt(kdf.Params, "r")
		if err != nil {
			return nil, err
		}
		p, err := keystoreParamInt(kdf.Params, "p")
		if err != nil {
			return nil, err
		}
		return scrypt.Key(password, salt, n, r, p, keystoreDKLen)
	case "pbkdf2":
		c, err := keystoreParamInt(kdf.Params, "c")
		if err != nil {
			return nil, err
		}
		if prf, _ := kdf.Params["prf"].(string); prf != "hmac-sha256" {
			return nil, fmt.Errorf("unsupported prf %q", prf)
		}
		return pbkdf2.Key(sha256.New, string(password), salt, c, keystoreDKLen)
	default:
		return nil, fmt.Errorf("unsupported kdf %q", kdf.Function)
	}
}

func keystoreAES256CTR(key, iv, in []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(in))
	cipher.NewCTR(block, iv).XORKeyStream(out, in)
	return out, nil
}

func keystoreChecksum(decryptionKey, cipherMessage []byte) string {
	h := sha256.New()
	h.Write(decryptionKey[32:64])
	h.Write(cipherMessage)
	return hex.EncodeToString(h.Sum(nil))
}

func encryptKeystore(accountSeed [32]byte, password []byte, kdf keystoreModule, iv []byte, pubkey [32]byte, path string, id uuid.UUID, description string) (*keystore, error) {
	if len(iv) != aes.BlockSize {
		return nil, fmt.Errorf("iv must be %d bytes", aes.BlockSize)
	}
	dk, err := keystoreDecryptionKey(password, &kdf)
	if err != nil {
		return nil, err
	}
	cipherMessage, err := keystoreAES256CTR(dk[:32], iv, accountSeed[:])
	if err != nil {
		return nil, err
	}
	return &keystore{
		Crypto: keystoreCrypto{
			KDF:      kdf,
			Checksum: keystoreModule{Function: "sha256", Params: map[string]any{}, Message: keystoreChecksum(dk, cipherMessage)},
			Cipher:   keystoreModule{Function: keystoreCipher, Params: map[string]any{"iv": hex.EncodeToString(iv)}, Message: hex.EncodeToString(cipherMessage)},
		},
		Description: description,
		Scheme:      keystoreScheme,
		Pubkey:      hex.EncodeToString(pubkey[:]),
		Path:        path,
		UUID:        id.String(),
		Version:     keystoreVersion,
	}, nil
}

func decryptKeystore(data []byte, password []byte) (accountSeed [32]byte, err error) {
	var ks keystore
	if err := json.Unmarshal(data, &ks); err != nil {
		return accountSeed, err
	}
	if ks.Version != keystoreVersion {
		return accountSeed, fmt.Errorf("unsupported keystore version %d", ks.Version)
	}
	if ks.Scheme != keystoreScheme {
		return accountSeed, fmt.Errorf("unknown scheme %q", ks.Scheme)
	}
	if ks.Crypto.Cipher.Function != keystoreCipher {
		return accountSeed, fmt.Errorf("unsupported cipher %q", ks.Crypto.Cipher.Function)
	}
	dk, err := keystoreDecryptionKey(password, &ks.Crypto.KDF)
	if err != nil {
		return accountSeed, err
	}
	cipherMessage, err := hex.DecodeString(ks.Crypto.Cipher.Message)
	if err != nil || len(cipherMessage) != 32 {
		return accountSeed, errors.New("bad cipher message")
	}
	if keystoreChecksum(dk, cipherMessage) != ks.Crypto.Checksum.Message {
		return accountSeed, errors.New("invalid password")
	}
	ivHex, _ := ks.Crypto.Cipher.Params["iv"].(string)
	iv, err := hex.DecodeString(ivHex)
	if err != nil || len(iv) != aes.BlockSize {
		return accountSeed, errors.New("bad iv")
	}
	secret, err := keystoreAES256CTR(dk[:32], iv, cipherMessage)
	if err != nil {
		return accountSeed, err
	}
	copy(accountSeed[:], secret)
	xmssSeed, err := XMSSSeed(accountSeed)
	if err != nil {
		return accountSeed, err
	}
	pubkey, err := xmssPubkey(xmssSeed)
	if err != nil {
		return accountSeed, err
	}
	if !bytes.EqualFold([]byte(hex.EncodeToString(pubkey[:])), []byte(ks.Pubkey)) {
		return accountSeed, errors.New("the public key of the decrypted seed is not the keystore's")
	}
	return accountSeed, nil
}

func newKeystore(accountSeed [32]byte, password string, pubkey [32]byte, path string) (*keystore, error) {
	var salt [32]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	var iv [aes.BlockSize]byte
	if _, err := rand.Read(iv[:]); err != nil {
		return nil, err
	}
	kdf := keystoreModule{
		Function: "pbkdf2",
		Params:   map[string]any{"dklen": keystoreDKLen, "c": 262144, "prf": "hmac-sha256", "salt": hex.EncodeToString(salt[:])},
		Message:  "",
	}
	return encryptKeystore(accountSeed, []byte(password), kdf, iv[:], pubkey, path, uuid.New(), "0x"+hex.EncodeToString(pubkey[:]))
}
