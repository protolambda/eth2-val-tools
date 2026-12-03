package main

import (
	"encoding/binary"
	"sync"

	"golang.org/x/crypto/sha3"
)

const (
	pqVRFTreeDepth     = 31
	pqVRFSecretDomain  = "VRF_SECRET"
	pqVRFLeafDomain    = "VRF_LEAF"
	pqVRFParallelDepth = 16
	pqVRFStateSize     = 32 + 4 + pqVRFTreeDepth*32
)

func pqKeccak256(data []byte) (out [32]byte) {
	h := sha3.NewLegacyKeccak256()
	h.Write(data)
	h.Sum(out[:0])
	return out
}

func pqVRFSecret(seed [32]byte, index uint64) [32]byte {
	var buf [len(pqVRFSecretDomain) + 40]byte
	copy(buf[:], pqVRFSecretDomain)
	copy(buf[len(pqVRFSecretDomain):], seed[:])
	binary.LittleEndian.PutUint64(buf[len(pqVRFSecretDomain)+32:], index)
	return pqKeccak256(buf[:])
}

func pqVRFLeaf(secret [32]byte, index uint64) [32]byte {
	var buf [len(pqVRFLeafDomain) + 40]byte
	copy(buf[:], pqVRFLeafDomain)
	copy(buf[len(pqVRFLeafDomain):], secret[:])
	binary.LittleEndian.PutUint64(buf[len(pqVRFLeafDomain)+32:], index)
	return pqKeccak256(buf[:])
}

func pqVRFHashPair(left, right [32]byte) [32]byte {
	var buf [64]byte
	copy(buf[:32], left[:])
	copy(buf[32:], right[:])
	return pqKeccak256(buf[:])
}

func pqVRFNode(seed [32]byte, height int, index uint64) [32]byte {
	if height == 0 {
		return pqVRFLeaf(pqVRFSecret(seed, index), index)
	}
	if height <= pqVRFParallelDepth {
		return pqVRFHashPair(pqVRFNode(seed, height-1, 2*index), pqVRFNode(seed, height-1, 2*index+1))
	}
	var wg sync.WaitGroup
	var left [32]byte
	wg.Add(1)
	go func() {
		defer wg.Done()
		left = pqVRFNode(seed, height-1, 2*index)
	}()
	right := pqVRFNode(seed, height-1, 2*index+1)
	wg.Wait()
	return pqVRFHashPair(left, right)
}

func pqVRFState(seed [32]byte, depth int) (root [32]byte, siblings [][32]byte) {
	siblings = make([][32]byte, depth)
	root = pqVRFNode(seed, 0, 0)
	for h := 0; h < depth; h++ {
		siblings[h] = pqVRFNode(seed, h, 1)
		root = pqVRFHashPair(root, siblings[h])
	}
	return root, siblings
}

func pqVRFStateRecord(root [32]byte, siblings [][32]byte) []byte {
	out := make([]byte, 0, 36+32*len(siblings))
	out = append(out, root[:]...)
	out = append(out, 0, 0, 0, 0)
	for i := range siblings {
		out = append(out, siblings[i][:]...)
	}
	return out
}
