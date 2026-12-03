#define PQVRF_HOST
#include <stdlib.h>
#include <string.h>
#include "pq_vrf_cuda_kernel.cu"

int pqvrf_cuda_host_run(const unsigned long long *pre, int depth, int subh, unsigned long long *out) {
    int top = depth - subh;
    size_t n = (size_t)1 << top;
    u64 *level = malloc(n * 4 * sizeof(u64));
    if (level == NULL) return 1;
    for (size_t t = 0; t < n; t++) subtree_root(pre, (u32)t, (u32)subh, level + 4 * t);
    memcpy(out, level, 4 * sizeof(u64));
    for (int k = 0; k < top; k++) {
        memcpy(out + 4 * (k + 1), level + 4, 4 * sizeof(u64));
        n >>= 1;
        for (size_t i = 0; i < n; i++) {
            u64 o[4];
            pair(level + 8 * i, level + 8 * i + 4, o);
            memcpy(level + 4 * i, o, sizeof(o));
        }
    }
    memcpy(out + 4 * (top + 1), level, 4 * sizeof(u64));
    free(level);
    return 0;
}
