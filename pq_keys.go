package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"
	"github.com/tyler-smith/go-bip39"
	"golang.org/x/sync/errgroup"
	leanpq "leanvm.org/go"

	"github.com/protolambda/eth2-val-tools/gpu"
)

const (
	pqKeyFileDomain  = "leanxmss-erc8517-keys"
	pqKeyRecordSize  = 64
	pqKeystoreName   = "voting-keystore.json"
	pqKeysDirName    = "keys"
	pqSecretsDirName = "secrets"
)

const pqKeysWarning = `
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
!!  WARNING: POST-QUANTUM KEY GENERATION TAKES A LONG TIME                    !!
!!                                                                            !!
!!  Every validator has a VRF tree of 2^31 leaves, 6.4 billion hashes:        !!
!!  minutes per validator on all cores of a fast machine,                     !!
!!  hours for a few hundred validators.                                      !!
!!  The run can be stopped and started again: finished keys are kept.         !!
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
`

const (
	pqXMSSCacheLeafA   = uint32(1 << 15)
	pqXMSSCacheLeafB   = uint32(1<<15 + 1<<29 + 1<<30)
	pqXMSSCacheSize    = 14696
	pqXMSSCacheTopSize = 4096
)

func pqXMSSPubkey(xmssSeed [32]byte) (pubkey [32]byte, err error) {
	key, err := leanpq.XmssSecretKeyFromSeed(xmssSeed)
	if err != nil {
		return pubkey, err
	}
	defer key.Close()
	return key.PublicKey()
}

func pqXMSSPubkeyAndCache(xmssSeed [32]byte) (pubkey [32]byte, cache []byte, err error) {
	key, err := leanpq.XmssSecretKeyFromSeed(xmssSeed)
	if err != nil {
		return pubkey, nil, err
	}
	defer key.Close()
	if pubkey, err = key.PublicKey(); err != nil {
		return pubkey, nil, err
	}
	if err := key.Prepare(pqXMSSCacheLeafA); err != nil {
		return pubkey, nil, err
	}
	if err := key.Prepare(pqXMSSCacheLeafB); err != nil {
		return pubkey, nil, err
	}
	if cache, err = key.CacheBytes(); err != nil {
		return pubkey, nil, err
	}
	if len(cache) != pqXMSSCacheSize {
		return pubkey, nil, fmt.Errorf("tree cache of %d bytes, want %d", len(cache), pqXMSSCacheSize)
	}
	return pubkey, cache, nil
}

func pqRoleName(role uint64) string {
	if role == pqRoleBuilder {
		return "builder"
	}
	return "validator"
}

func pqKeyFileBase(seed []byte, chainID, role uint64) string {
	hash := sha256.Sum256(append([]byte(pqKeyFileDomain), seed...))
	return fmt.Sprintf("%s-%d-%s", hex.EncodeToString(hash[:8]), chainID, pqRoleName(role))
}

func pqReadRecord(f *os.File, index uint64, size int) ([]byte, error) {
	record := make([]byte, size)
	n, err := f.ReadAt(record, int64(index)*int64(size))
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if n != size {
		return make([]byte, size), nil
	}
	return record, nil
}

type pqKeysConfig struct {
	seed        []byte
	chainID     uint64
	role        uint64
	accountMin  uint64
	accountMax  uint64
	outLoc      string
	vrf         bool
	vrfDepth    int
	gpu         gpu.Backend
	keystores   bool
	xmssCache   bool
	maxParallel int
	log         func(format string, args ...any)
}

func pqWriteKeystore(cfg *pqKeysConfig, accountSeed, pubkey [32]byte, account uint64) error {
	pubHex := "0x" + hex.EncodeToString(pubkey[:])
	keyDir := filepath.Join(cfg.outLoc, pqKeysDirName, pubHex)
	keyPath := filepath.Join(keyDir, pqKeystoreName)
	if _, err := os.Stat(keyPath); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	var pass [32]byte
	if _, err := rand.Read(pass[:]); err != nil {
		return err
	}
	passphrase := base64.URLEncoding.EncodeToString(pass[:])
	keystore, err := newPQKeystore(accountSeed, passphrase, pubkey, pqAccountPath(cfg.chainID, cfg.role, account))
	if err != nil {
		return err
	}
	dat, err := json.Marshal(keystore)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(keyDir, os.ModePerm); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(cfg.outLoc, pqSecretsDirName, pubHex), []byte(passphrase), 0600); err != nil {
		return err
	}
	return os.WriteFile(keyPath, dat, 0644)
}

func generatePQKeys(cfg *pqKeysConfig) error {
	if cfg.accountMax <= cfg.accountMin {
		return fmt.Errorf("empty account range [%d, %d)", cfg.accountMin, cfg.accountMax)
	}
	if _, err := pqAccountSeed(cfg.seed, cfg.chainID, cfg.role, cfg.accountMax-1); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(cfg.outLoc, pqSecretsDirName), os.ModePerm); err != nil {
		return err
	}
	base := filepath.Join(cfg.outLoc, pqKeyFileBase(cfg.seed, cfg.chainID, cfg.role))
	keyFile, err := os.OpenFile(base+".bin", os.O_CREATE|os.O_RDWR, 0644)
	if err != nil {
		return err
	}
	defer keyFile.Close()

	var cacheFile *os.File
	if cfg.xmssCache {
		if cacheFile, err = os.OpenFile(base+".xmss", os.O_CREATE|os.O_RDWR, 0644); err != nil {
			return err
		}
		defer cacheFile.Close()
	}

	withVRF := cfg.vrf && cfg.role == pqRoleValidator
	var work errgroup.Group
	keys := func() error {
		return generatePQXMSSKeys(cfg, keyFile, cacheFile)
	}
	if withVRF && cfg.gpu != nil {
		work.Go(keys)
	} else if err := keys(); err != nil {
		return err
	}
	if withVRF {
		work.Go(func() error {
			return generatePQVRFTrees(cfg, keyFile, base+".vrf")
		})
	}
	if err := work.Wait(); err != nil {
		return err
	}

	size := int64(cfg.accountMax) * pqKeyRecordSize
	if info, err := keyFile.Stat(); err != nil {
		return err
	} else if info.Size() < size {
		return keyFile.Truncate(size)
	}
	return nil
}

func generatePQXMSSKeys(cfg *pqKeysConfig, keyFile, cacheFile *os.File) error {
	count := cfg.accountMax - cfg.accountMin

	var g errgroup.Group
	g.SetLimit(cfg.maxParallel)
	var done atomic.Uint64
	for account := cfg.accountMin; account < cfg.accountMax; account++ {
		g.Go(func() error {
			accountSeed, err := pqAccountSeed(cfg.seed, cfg.chainID, cfg.role, account)
			if err != nil {
				return err
			}
			xmssSeed, err := pqXMSSSeed(accountSeed)
			if err != nil {
				return err
			}
			var pubkey [32]byte
			if cfg.xmssCache {
				var cache []byte
				if pubkey, cache, err = pqXMSSPubkeyAndCache(xmssSeed); err != nil {
					return err
				}
				if _, err := cacheFile.WriteAt(cache, int64(account)*pqXMSSCacheSize); err != nil {
					return err
				}
			} else if pubkey, err = pqXMSSPubkey(xmssSeed); err != nil {
				return err
			}
			if _, err := keyFile.WriteAt(pubkey[:], int64(account)*pqKeyRecordSize); err != nil {
				return err
			}
			if cfg.keystores {
				if err := pqWriteKeystore(cfg, accountSeed, pubkey, account); err != nil {
					return err
				}
			}
			if n := done.Add(1); n%100 == 0 || n == count {
				cfg.log("leanXMSS public key %d/%d", n, count)
			}
			return nil
		})
	}
	return g.Wait()
}

func generatePQVRFTrees(cfg *pqKeysConfig, keyFile *os.File, vrfPath string) error {
	vrfFile, err := os.OpenFile(vrfPath, os.O_CREATE|os.O_RDWR, 0644)
	if err != nil {
		return err
	}
	defer vrfFile.Close()

	stateSize := 36 + 32*cfg.vrfDepth
	begin := time.Now()
	hashed := uint64(0)
	for account := cfg.accountMin; account < cfg.accountMax; account++ {
		state, err := pqReadRecord(vrfFile, account, stateSize)
		if err != nil {
			return err
		}
		if [32]byte(state[:32]) == [32]byte{} {
			accountSeed, err := pqAccountSeed(cfg.seed, cfg.chainID, cfg.role, account)
			if err != nil {
				return err
			}
			vrfSeed, err := pqVRFSeed(accountSeed)
			if err != nil {
				return err
			}
			var root [32]byte
			var siblings [][32]byte
			if cfg.gpu != nil {
				root, siblings, err = pqVRFStateGPU(cfg.gpu, vrfSeed, cfg.vrfDepth)
				if err != nil {
					return fmt.Errorf("failed to hash the VRF tree of account %d on the gpu: %w", account, err)
				}
			} else {
				root, siblings = pqVRFState(vrfSeed, cfg.vrfDepth)
			}
			state = pqVRFStateRecord(root, siblings)
			if _, err := vrfFile.WriteAt(state, int64(account)*int64(stateSize)); err != nil {
				return err
			}
			hashed++
			left := cfg.accountMax - account - 1
			perKey := time.Since(begin) / time.Duration(hashed)
			cfg.log("VRF tree of account %d: root 0x%x, %s per tree, at most %s left for %d accounts",
				account, root, perKey.Round(10*time.Millisecond), (perKey * time.Duration(left)).Round(time.Second), left)
		}
		if _, err := keyFile.WriteAt(state[:32], int64(account)*pqKeyRecordSize+32); err != nil {
			return err
		}
	}
	return nil
}

func createPQKeysCmd() *cobra.Command {
	var accountMin uint64
	var accountMax uint64

	var mnemonic string
	var passphrase string
	var chainID uint64
	var roleStr string

	var outputDataPath string
	var vrf bool
	var keystores bool
	var xmssCache bool
	var maxParallel int
	var gpuChoice string

	cmd := &cobra.Command{
		Use:   "pq-keys",
		Short: "Generate the post-quantum keys of a range of accounts: ERC-8519 keystores, leanXMSS public keys, VRF roots and VRF tree states. SLOW: every validator's VRF tree takes minutes.",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			checkErr := makeCheckErr(cmd)

			role, err := pqRoleFromString(roleStr)
			checkErr(err, "bad role")
			if maxParallel <= 0 {
				checkErr(fmt.Errorf("invalid max-parallel %d", maxParallel), "")
			}

			mnemonic = strings.TrimSpace(mnemonic)
			if !bip39.IsMnemonicValid(mnemonic) {
				checkErr(errors.New("mnemonic is not valid"), "bad mnemonic")
			}

			logf := func(format string, args ...any) {
				cmd.PrintErrf(time.Now().Format(time.TimeOnly)+" "+format+"\n", args...)
			}

			var backend gpu.Backend
			if vrf && role == pqRoleValidator {
				cmd.PrintErr(pqKeysWarning)
				backend, err = gpu.Open(gpuChoice, pqVRFGPUSubtreeHeight, logf)
				checkErr(err, "failed to open the gpu")
				if backend != nil {
					logf("hashing VRF trees on the gpu (%s)", backend.Name())
				} else {
					logf("hashing VRF trees on the cpu: no gpu in use, expect minutes per validator")
				}
			}

			cfg := &pqKeysConfig{
				seed:        bip39.NewSeed(mnemonic, passphrase),
				chainID:     chainID,
				role:        role,
				accountMin:  accountMin,
				accountMax:  accountMax,
				outLoc:      outputDataPath,
				vrf:         vrf,
				vrfDepth:    pqVRFTreeDepth,
				keystores:   keystores,
				xmssCache:   xmssCache,
				maxParallel: maxParallel,
				gpu:         backend,
				log:         logf,
			}
			checkErr(generatePQKeys(cfg), "failed to generate post-quantum keys")
			cmd.Println(filepath.Join(outputDataPath, pqKeyFileBase(cfg.seed, chainID, role)) + ".bin")
		},
	}
	cmd.Flags().StringVar(&mnemonic, "mnemonic", "", "Mnemonic to derive the post-quantum seeds from.")
	cmd.Flags().StringVar(&passphrase, "passphrase", "", "Optional BIP-39 passphrase of the mnemonic.")
	cmd.Flags().Uint64Var(&chainID, "chain-id", 0, "EIP-155 chain ID (DEPOSIT_CHAIN_ID) of the network the keys are used on, e.g. 1 for mainnet.")
	cmd.Flags().StringVar(&roleStr, "role", "validator", "Role of the accounts: validator or builder. Builders have no VRF tree.")
	cmd.Flags().Uint64Var(&accountMin, "source-min", 0, "Minimum account index in HD path range (incl.)")
	cmd.Flags().Uint64Var(&accountMax, "source-max", 0, "Maximum account index in HD path range (excl.)")
	cmd.Flags().StringVar(&outputDataPath, "out-loc", "assigned_data", "Path of the output data: the key files, and the keys and secrets dirs of the keystores. An existing output is completed, not overwritten.")
	cmd.Flags().BoolVar(&vrf, "vrf", true, "Hash the VRF tree of every validator, for its VRF root and its VRF tree state. Disable to only get public keys and keystores.")
	cmd.Flags().BoolVar(&keystores, "keystores", true, "Write an ERC-8519 keystore and its password for every account.")
	cmd.Flags().BoolVar(&xmssCache, "xmss-cache", true, "Write the leanXMSS tree cache of every account: its top tree and the two bottom trees it signs in first, which a validator client loads instead of building them.")
	cmd.Flags().IntVar(&maxParallel, "max-parallel", runtime.NumCPU(), "Configure maximum number of worker routines deriving public keys.")
	cmd.Flags().StringVar(&gpuChoice, "gpu", "auto", "GPU to hash the VRF trees on: auto (the first of metal and cuda this machine has, else the cpu), metal, cuda or off.")
	cmd.Flags().IntVar(&pqVRFGPUSubtreeHeight, "gpu-subtree-height", pqVRFGPUSubtreeHeight, "Height of the subtrees each GPU thread hashes on its own, to tune the GPU throughput. 0 is the default of the GPU kind.")
	_ = cmd.Flags().MarkHidden("gpu-subtree-height")
	_ = cmd.MarkFlagRequired("chain-id")

	return cmd
}
