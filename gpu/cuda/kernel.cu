typedef unsigned long long u64;
typedef unsigned int u32;

#ifdef PQVRF_HOST
#define PQVRF_FN static
#else
#define PQVRF_FN __device__ __forceinline__
#endif

#define PQVRF_ROL(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

PQVRF_FN void keccak_f(u64 *s) {
    const u64 rc[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
    u64 a0 = s[0], a1 = s[1], a2 = s[2], a3 = s[3], a4 = s[4], a5 = s[5], a6 = s[6], a7 = s[7], a8 = s[8], a9 = s[9], a10 = s[10], a11 = s[11], a12 = s[12], a13 = s[13], a14 = s[14], a15 = s[15], a16 = s[16], a17 = s[17], a18 = s[18], a19 = s[19], a20 = s[20], a21 = s[21], a22 = s[22], a23 = s[23], a24 = s[24];
    for (int r = 0; r < 24; r++) {
        u64 c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;
        u64 c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;
        u64 c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;
        u64 c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;
        u64 c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;
        u64 d0 = c4 ^ PQVRF_ROL(c1, 1);
        u64 d1 = c0 ^ PQVRF_ROL(c2, 1);
        u64 d2 = c1 ^ PQVRF_ROL(c3, 1);
        u64 d3 = c2 ^ PQVRF_ROL(c4, 1);
        u64 d4 = c3 ^ PQVRF_ROL(c0, 1);
        u64 b0 = (a0 ^ d0);
        u64 b1 = PQVRF_ROL(a6 ^ d1, 44);
        u64 b2 = PQVRF_ROL(a12 ^ d2, 43);
        u64 b3 = PQVRF_ROL(a18 ^ d3, 21);
        u64 b4 = PQVRF_ROL(a24 ^ d4, 14);
        u64 b5 = PQVRF_ROL(a3 ^ d3, 28);
        u64 b6 = PQVRF_ROL(a9 ^ d4, 20);
        u64 b7 = PQVRF_ROL(a10 ^ d0, 3);
        u64 b8 = PQVRF_ROL(a16 ^ d1, 45);
        u64 b9 = PQVRF_ROL(a22 ^ d2, 61);
        u64 b10 = PQVRF_ROL(a1 ^ d1, 1);
        u64 b11 = PQVRF_ROL(a7 ^ d2, 6);
        u64 b12 = PQVRF_ROL(a13 ^ d3, 25);
        u64 b13 = PQVRF_ROL(a19 ^ d4, 8);
        u64 b14 = PQVRF_ROL(a20 ^ d0, 18);
        u64 b15 = PQVRF_ROL(a4 ^ d4, 27);
        u64 b16 = PQVRF_ROL(a5 ^ d0, 36);
        u64 b17 = PQVRF_ROL(a11 ^ d1, 10);
        u64 b18 = PQVRF_ROL(a17 ^ d2, 15);
        u64 b19 = PQVRF_ROL(a23 ^ d3, 56);
        u64 b20 = PQVRF_ROL(a2 ^ d2, 62);
        u64 b21 = PQVRF_ROL(a8 ^ d3, 55);
        u64 b22 = PQVRF_ROL(a14 ^ d4, 39);
        u64 b23 = PQVRF_ROL(a15 ^ d0, 41);
        u64 b24 = PQVRF_ROL(a21 ^ d1, 2);
        a0 = b0 ^ (~b1 & b2);
        a1 = b1 ^ (~b2 & b3);
        a2 = b2 ^ (~b3 & b4);
        a3 = b3 ^ (~b4 & b0);
        a4 = b4 ^ (~b0 & b1);
        a5 = b5 ^ (~b6 & b7);
        a6 = b6 ^ (~b7 & b8);
        a7 = b7 ^ (~b8 & b9);
        a8 = b8 ^ (~b9 & b5);
        a9 = b9 ^ (~b5 & b6);
        a10 = b10 ^ (~b11 & b12);
        a11 = b11 ^ (~b12 & b13);
        a12 = b12 ^ (~b13 & b14);
        a13 = b13 ^ (~b14 & b10);
        a14 = b14 ^ (~b10 & b11);
        a15 = b15 ^ (~b16 & b17);
        a16 = b16 ^ (~b17 & b18);
        a17 = b17 ^ (~b18 & b19);
        a18 = b18 ^ (~b19 & b15);
        a19 = b19 ^ (~b15 & b16);
        a20 = b20 ^ (~b21 & b22);
        a21 = b21 ^ (~b22 & b23);
        a22 = b22 ^ (~b23 & b24);
        a23 = b23 ^ (~b24 & b20);
        a24 = b24 ^ (~b20 & b21);
        a0 ^= rc[r];
    }
    s[0] = a0;
    s[1] = a1;
    s[2] = a2;
    s[3] = a3;
    s[4] = a4;
    s[5] = a5;
    s[6] = a6;
    s[7] = a7;
    s[8] = a8;
    s[9] = a9;
    s[10] = a10;
    s[11] = a11;
    s[12] = a12;
    s[13] = a13;
    s[14] = a14;
    s[15] = a15;
    s[16] = a16;
    s[17] = a17;
    s[18] = a18;
    s[19] = a19;
    s[20] = a20;
    s[21] = a21;
    s[22] = a22;
    s[23] = a23;
    s[24] = a24;
}

PQVRF_FN void leaf(const u64 *pre, u64 index, u64 *out) {
    u64 s[25];
    for (int k = 0; k < 25; k++) s[k] = 0;
    for (int k = 0; k < 7; k++) s[k] = pre[k];
    s[5] ^= index << 16;
    s[6] ^= index >> 48;
    s[16] = 0x8000000000000000ULL;
    keccak_f(s);
    u64 secret[4] = {s[0], s[1], s[2], s[3]};
    for (int k = 0; k < 25; k++) s[k] = 0;
    s[0] = 0x4641454c5f465256ULL;
    for (int k = 0; k < 4; k++) s[1 + k] = secret[k];
    s[5] = index;
    s[6] = 1;
    s[16] = 0x8000000000000000ULL;
    keccak_f(s);
    for (int k = 0; k < 4; k++) out[k] = s[k];
}

PQVRF_FN void pair(const u64 *l, const u64 *r, u64 *out) {
    u64 s[25];
    for (int k = 0; k < 25; k++) s[k] = 0;
    for (int k = 0; k < 4; k++) {
        s[k] = l[k];
        s[4 + k] = r[k];
    }
    s[8] = 1;
    s[16] = 0x8000000000000000ULL;
    keccak_f(s);
    for (int k = 0; k < 4; k++) out[k] = s[k];
}

#define PQVRF_MAX_SUBTREE_HEIGHT 16

PQVRF_FN void subtree_root(const u64 *pre, u32 t, u32 subh, u64 *root) {
    u64 lvl[PQVRF_MAX_SUBTREE_HEIGHT][4];
    u64 first = (u64)t << subh;
    for (u32 i = 0; i < (1u << subh); i++) {
        u64 n[4];
        leaf(pre, first + i, n);
        int stored = 0;
        for (u32 j = 0; j < subh; j++) {
            if (!stored) {
                if (((i >> j) & 1) == 0) {
                    for (int k = 0; k < 4; k++) lvl[j][k] = n[k];
                    stored = 1;
                } else {
                    u64 m[4];
                    pair(lvl[j], n, m);
                    for (int k = 0; k < 4; k++) n[k] = m[k];
                }
            }
        }
        if (!stored) {
            for (int k = 0; k < 4; k++) root[k] = n[k];
        }
    }
}

#ifndef PQVRF_HOST
extern "C" __global__ void subtree(const u64 *pre, u64 *out, u32 base, u32 count, u32 subh) {
    u32 i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= count) return;
    u32 t = base + i;
    u64 root[4];
    subtree_root(pre, t, subh, root);
    for (int k = 0; k < 4; k++) out[4 * (u64)t + k] = root[k];
}

extern "C" __global__ void reduce(const u64 *in, u64 *out, u32 count) {
    u32 i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= count) return;
    u64 l[4], r[4], o[4];
    for (int k = 0; k < 4; k++) {
        l[k] = in[8 * (u64)i + k];
        r[k] = in[8 * (u64)i + 4 + k];
    }
    pair(l, r, o);
    for (int k = 0; k < 4; k++) out[4 * (u64)i + k] = o[k];
}
#endif
