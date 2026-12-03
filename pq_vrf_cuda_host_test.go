//go:build cgo

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/tyler-smith/go-bip39"

	"github.com/protolambda/eth2-val-tools/gpu"
	"github.com/protolambda/eth2-val-tools/gpu/cuda"
)

func TestPQVRFCUDAKernelOnHost(t *testing.T) {
	const subtreeHeight = 4
	backend := cuda.NewHost(subtreeHeight)
	seed := [32]byte(mustHex(t, "daf88216f203768b2b7f5ad1f660622ceed2a74e2d39c80adba2319fb494b341"))
	for _, depth := range []int{5, 9, 14} {
		root, siblings, err := pqVRFStateGPU(backend, seed, depth)
		if err != nil {
			t.Fatal(err)
		}
		wantRoot, wantSiblings := pqVRFState(seed, depth)
		if root != wantRoot {
			t.Fatalf("depth %d: kernel root %x, cpu root %x", depth, root, wantRoot)
		}
		for i := range wantSiblings {
			if siblings[i] != wantSiblings[i] {
				t.Fatalf("depth %d: sibling %d differs", depth, i)
			}
		}
	}
}

func TestGeneratePQKeysWithGPU(t *testing.T) {
	seed := bip39.NewSeed(pqTestMnemonic, "TREZOR")
	run := func(backend gpu.Backend) (keys, states []byte) {
		out := t.TempDir()
		cfg := &pqKeysConfig{
			seed: seed, chainID: 1, role: pqRoleValidator, accountMin: 1, accountMax: 4,
			outLoc: out, vrf: true, vrfDepth: 8, gpu: backend, maxParallel: 2,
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
		states, err = os.ReadFile(base + ".vrf")
		if err != nil {
			t.Fatal(err)
		}
		return keys, states
	}
	gpuKeys, gpuStates := run(cuda.NewHost(4))
	cpuKeys, cpuStates := run(nil)
	if len(gpuKeys) != 4*64 || !bytes.Equal(gpuKeys, cpuKeys) || !bytes.Equal(gpuStates, cpuStates) {
		t.Fatal("keys generated next to the gpu differ from those generated on the cpu")
	}
	if bytes.Equal(gpuKeys[64:96], make([]byte, 32)) || bytes.Equal(gpuKeys[96:128], make([]byte, 32)) {
		t.Fatal("expected a public key and a vrf root for account 1")
	}
}
