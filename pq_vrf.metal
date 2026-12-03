#include <metal_stdlib>
using namespace metal;

constant uint RCE[24] = {0x00000001u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000001u, 0x00000001u, 0x00000001u, 0x00000001u, 0x00000000u, 0x00000000u, 0x00000001u, 0x00000000u, 0x00000001u, 0x00000001u, 0x00000001u, 0x00000001u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000001u, 0x00000000u, 0x00000001u, 0x00000000u};
constant uint RCO[24] = {0x00000000u, 0x00000089u, 0x8000008bu, 0x80008080u, 0x0000008bu, 0x00008000u, 0x80008088u, 0x80000082u, 0x0000000bu, 0x0000000au, 0x00008082u, 0x00008003u, 0x0000808bu, 0x8000000bu, 0x8000008au, 0x80000081u, 0x80000081u, 0x80000008u, 0x00000083u, 0x80008003u, 0x80008088u, 0x80000088u, 0x00008000u, 0x80008082u};
static inline void keccak_f(thread uint *e, thread uint *o) {
    for (int r = 0; r < 24; r++) {
        uint ce0 = e[0] ^ e[5] ^ e[10] ^ e[15] ^ e[20];
        uint co0 = o[0] ^ o[5] ^ o[10] ^ o[15] ^ o[20];
        uint ce1 = e[1] ^ e[6] ^ e[11] ^ e[16] ^ e[21];
        uint co1 = o[1] ^ o[6] ^ o[11] ^ o[16] ^ o[21];
        uint ce2 = e[2] ^ e[7] ^ e[12] ^ e[17] ^ e[22];
        uint co2 = o[2] ^ o[7] ^ o[12] ^ o[17] ^ o[22];
        uint ce3 = e[3] ^ e[8] ^ e[13] ^ e[18] ^ e[23];
        uint co3 = o[3] ^ o[8] ^ o[13] ^ o[18] ^ o[23];
        uint ce4 = e[4] ^ e[9] ^ e[14] ^ e[19] ^ e[24];
        uint co4 = o[4] ^ o[9] ^ o[14] ^ o[19] ^ o[24];
        uint de0 = ce4 ^ rotate(co1, 1u);
        uint do0 = co4 ^ ce1;
        uint de1 = ce0 ^ rotate(co2, 1u);
        uint do1 = co0 ^ ce2;
        uint de2 = ce1 ^ rotate(co3, 1u);
        uint do2 = co1 ^ ce3;
        uint de3 = ce2 ^ rotate(co4, 1u);
        uint do3 = co2 ^ ce4;
        uint de4 = ce3 ^ rotate(co0, 1u);
        uint do4 = co3 ^ ce0;
        uint be0 = (e[0] ^ de0); uint bo0 = (o[0] ^ do0);
        uint be1 = rotate((e[6] ^ de1), 22u); uint bo1 = rotate((o[6] ^ do1), 22u);
        uint be2 = rotate((o[12] ^ do2), 22u); uint bo2 = rotate((e[12] ^ de2), 21u);
        uint be3 = rotate((o[18] ^ do3), 11u); uint bo3 = rotate((e[18] ^ de3), 10u);
        uint be4 = rotate((e[24] ^ de4), 7u); uint bo4 = rotate((o[24] ^ do4), 7u);
        uint be5 = rotate((e[3] ^ de3), 14u); uint bo5 = rotate((o[3] ^ do3), 14u);
        uint be6 = rotate((e[9] ^ de4), 10u); uint bo6 = rotate((o[9] ^ do4), 10u);
        uint be7 = rotate((o[10] ^ do0), 2u); uint bo7 = rotate((e[10] ^ de0), 1u);
        uint be8 = rotate((o[16] ^ do1), 23u); uint bo8 = rotate((e[16] ^ de1), 22u);
        uint be9 = rotate((o[22] ^ do2), 31u); uint bo9 = rotate((e[22] ^ de2), 30u);
        uint be10 = rotate((o[1] ^ do1), 1u); uint bo10 = (e[1] ^ de1);
        uint be11 = rotate((e[7] ^ de2), 3u); uint bo11 = rotate((o[7] ^ do2), 3u);
        uint be12 = rotate((o[13] ^ do3), 13u); uint bo12 = rotate((e[13] ^ de3), 12u);
        uint be13 = rotate((e[19] ^ de4), 4u); uint bo13 = rotate((o[19] ^ do4), 4u);
        uint be14 = rotate((e[20] ^ de0), 9u); uint bo14 = rotate((o[20] ^ do0), 9u);
        uint be15 = rotate((o[4] ^ do4), 14u); uint bo15 = rotate((e[4] ^ de4), 13u);
        uint be16 = rotate((e[5] ^ de0), 18u); uint bo16 = rotate((o[5] ^ do0), 18u);
        uint be17 = rotate((e[11] ^ de1), 5u); uint bo17 = rotate((o[11] ^ do1), 5u);
        uint be18 = rotate((o[17] ^ do2), 8u); uint bo18 = rotate((e[17] ^ de2), 7u);
        uint be19 = rotate((e[23] ^ de3), 28u); uint bo19 = rotate((o[23] ^ do3), 28u);
        uint be20 = rotate((e[2] ^ de2), 31u); uint bo20 = rotate((o[2] ^ do2), 31u);
        uint be21 = rotate((o[8] ^ do3), 28u); uint bo21 = rotate((e[8] ^ de3), 27u);
        uint be22 = rotate((o[14] ^ do4), 20u); uint bo22 = rotate((e[14] ^ de4), 19u);
        uint be23 = rotate((o[15] ^ do0), 21u); uint bo23 = rotate((e[15] ^ de0), 20u);
        uint be24 = rotate((e[21] ^ de1), 1u); uint bo24 = rotate((o[21] ^ do1), 1u);
        e[0] = be0 ^ (~be1 & be2); o[0] = bo0 ^ (~bo1 & bo2);
        e[1] = be1 ^ (~be2 & be3); o[1] = bo1 ^ (~bo2 & bo3);
        e[2] = be2 ^ (~be3 & be4); o[2] = bo2 ^ (~bo3 & bo4);
        e[3] = be3 ^ (~be4 & be0); o[3] = bo3 ^ (~bo4 & bo0);
        e[4] = be4 ^ (~be0 & be1); o[4] = bo4 ^ (~bo0 & bo1);
        e[5] = be5 ^ (~be6 & be7); o[5] = bo5 ^ (~bo6 & bo7);
        e[6] = be6 ^ (~be7 & be8); o[6] = bo6 ^ (~bo7 & bo8);
        e[7] = be7 ^ (~be8 & be9); o[7] = bo7 ^ (~bo8 & bo9);
        e[8] = be8 ^ (~be9 & be5); o[8] = bo8 ^ (~bo9 & bo5);
        e[9] = be9 ^ (~be5 & be6); o[9] = bo9 ^ (~bo5 & bo6);
        e[10] = be10 ^ (~be11 & be12); o[10] = bo10 ^ (~bo11 & bo12);
        e[11] = be11 ^ (~be12 & be13); o[11] = bo11 ^ (~bo12 & bo13);
        e[12] = be12 ^ (~be13 & be14); o[12] = bo12 ^ (~bo13 & bo14);
        e[13] = be13 ^ (~be14 & be10); o[13] = bo13 ^ (~bo14 & bo10);
        e[14] = be14 ^ (~be10 & be11); o[14] = bo14 ^ (~bo10 & bo11);
        e[15] = be15 ^ (~be16 & be17); o[15] = bo15 ^ (~bo16 & bo17);
        e[16] = be16 ^ (~be17 & be18); o[16] = bo16 ^ (~bo17 & bo18);
        e[17] = be17 ^ (~be18 & be19); o[17] = bo17 ^ (~bo18 & bo19);
        e[18] = be18 ^ (~be19 & be15); o[18] = bo18 ^ (~bo19 & bo15);
        e[19] = be19 ^ (~be15 & be16); o[19] = bo19 ^ (~bo15 & bo16);
        e[20] = be20 ^ (~be21 & be22); o[20] = bo20 ^ (~bo21 & bo22);
        e[21] = be21 ^ (~be22 & be23); o[21] = bo21 ^ (~bo22 & bo23);
        e[22] = be22 ^ (~be23 & be24); o[22] = bo22 ^ (~bo23 & bo24);
        e[23] = be23 ^ (~be24 & be20); o[23] = bo23 ^ (~bo24 & bo20);
        e[24] = be24 ^ (~be20 & be21); o[24] = bo24 ^ (~bo20 & bo21);
        e[0] ^= RCE[r]; o[0] ^= RCO[r];
    }
}


static inline uint squeeze(uint x) {
    x &= 0x55555555u;
    x = (x | (x >> 1)) & 0x33333333u;
    x = (x | (x >> 2)) & 0x0F0F0F0Fu;
    x = (x | (x >> 4)) & 0x00FF00FFu;
    x = (x | (x >> 8)) & 0x0000FFFFu;
    return x;
}

static inline void il(ulong v, thread uint &e, thread uint &o) {
    uint lo = (uint)v, hi = (uint)(v >> 32);
    e = squeeze(lo) | (squeeze(hi) << 16);
    o = squeeze(lo >> 1) | (squeeze(hi >> 1) << 16);
}

static inline void leaf(constant uint *sl, ulong index, thread uint *out) {
    uint e[25], o[25];
    for (int k = 0; k < 25; k++) { e[k] = 0; o[k] = 0; }
    for (int k = 0; k < 7; k++) { e[k] = sl[2 * k]; o[k] = sl[2 * k + 1]; }
    uint ie, io;
    il(index << 16, ie, io);
    e[5] ^= ie; o[5] ^= io;
    il(index >> 48, ie, io);
    e[6] ^= ie; o[6] ^= io;
    o[16] = 0x80000000u;
    keccak_f(e, o);
    uint t[8] = {e[0], o[0], e[1], o[1], e[2], o[2], e[3], o[3]};
    for (int k = 0; k < 25; k++) { e[k] = 0; o[k] = 0; }
    e[0] = 0xa9bafaceu; o[0] = 0x10023111u;
    for (int k = 0; k < 4; k++) { e[1 + k] = t[2 * k]; o[1 + k] = t[2 * k + 1]; }
    il(index, ie, io);
    e[5] = ie; o[5] = io;
    e[6] = 1u;
    o[16] = 0x80000000u;
    keccak_f(e, o);
    for (int k = 0; k < 4; k++) { out[2 * k] = e[k]; out[2 * k + 1] = o[k]; }
}

static inline void pair(thread uint *l, thread uint *r, thread uint *out) {
    uint e[25], o[25];
    for (int k = 0; k < 25; k++) { e[k] = 0; o[k] = 0; }
    for (int k = 0; k < 4; k++) { e[k] = l[2 * k]; o[k] = l[2 * k + 1]; e[4 + k] = r[2 * k]; o[4 + k] = r[2 * k + 1]; }
    e[8] = 1u;
    o[16] = 0x80000000u;
    keccak_f(e, o);
    for (int k = 0; k < 4; k++) { out[2 * k] = e[k]; out[2 * k + 1] = o[k]; }
}

kernel void subtree(constant uint *sl [[buffer(0)]], device uint *out [[buffer(1)]],
                    constant uint &base [[buffer(2)]], uint tid [[thread_position_in_grid]]) {
    uint t = base + tid;
    uint lvl[SUBH][8];
    uint root[8];
    ulong first = (ulong)t << SUBH;
    for (uint i = 0; i < (1u << SUBH); i++) {
        uint n[8];
        leaf(sl, first + i, n);
        bool stored = false;
        for (int j = 0; j < SUBH; j++) {
            if (!stored) {
                if (((i >> j) & 1) == 0) {
                    for (int k = 0; k < 8; k++) lvl[j][k] = n[k];
                    stored = true;
                } else {
                    pair(lvl[j], n, n);
                }
            }
        }
        if (!stored) { for (int k = 0; k < 8; k++) root[k] = n[k]; }
    }
    for (int k = 0; k < 8; k++) out[8 * t + k] = root[k];
}

kernel void reduce(device const uint *in [[buffer(0)]], device uint *out [[buffer(1)]],
                   uint i [[thread_position_in_grid]]) {
    uint l[8], r[8], o[8];
    for (int k = 0; k < 8; k++) { l[k] = in[16 * i + k]; r[k] = in[16 * i + 8 + k]; }
    pair(l, r, o);
    for (int k = 0; k < 8; k++) out[8 * i + k] = o[k];
}
