package lanes

func Interleave(v uint64) (even, odd uint32) {
	for i := 0; i < 32; i++ {
		even |= uint32(v>>(2*i)&1) << i
		odd |= uint32(v>>(2*i+1)&1) << i
	}
	return even, odd
}

func Deinterleave(even, odd uint32) (v uint64) {
	for i := 0; i < 32; i++ {
		v |= uint64(even>>i&1) << (2 * i)
		v |= uint64(odd>>i&1) << (2*i + 1)
	}
	return v
}
