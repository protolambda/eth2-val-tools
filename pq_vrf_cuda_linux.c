#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pq_vrf_cuda.h"

typedef unsigned long long u64;
typedef u64 CUdeviceptr;
typedef void *CUcontext;
typedef void *CUmodule;
typedef void *CUfunction;

static int (*cuInit)(unsigned int);
static int (*cuDeviceGetCount)(int *);
static int (*cuDeviceGet)(int *, int);
static int (*cuDeviceGetName)(char *, int, int);
static int (*cuCtxCreate)(CUcontext *, unsigned int, int);
static int (*cuCtxSetCurrent)(CUcontext);
static int (*cuCtxSynchronize)(void);
static int (*cuModuleLoadData)(CUmodule *, const void *);
static int (*cuModuleGetFunction)(CUfunction *, CUmodule, const char *);
static int (*cuMemAlloc)(CUdeviceptr *, size_t);
static int (*cuMemFree)(CUdeviceptr);
static int (*cuMemcpyHtoD)(CUdeviceptr, const void *, size_t);
static int (*cuMemcpyDtoH)(void *, CUdeviceptr, size_t);
static int (*cuLaunchKernel)(CUfunction, unsigned int, unsigned int, unsigned int, unsigned int, unsigned int, unsigned int,
                             unsigned int, void *, void **, void **);

static CUcontext context;
static CUfunction subtree_fn;
static CUfunction reduce_fn;
static CUdeviceptr pre_dev;
static CUdeviceptr nodes_dev;
static size_t nodes_size;

static int fail(char *err, int err_len, const char *what, int code) {
    snprintf(err, err_len, "%s (code %d)", what, code);
    return 1;
}

static void *open_first(const char *const *names) {
    for (int i = 0; names[i] != NULL; i++) {
        void *lib = dlopen(names[i], RTLD_NOW | RTLD_GLOBAL);
        if (lib != NULL) return lib;
    }
    return NULL;
}

#define LOAD(lib, var, symbol)                                         \
    do {                                                               \
        var = dlsym(lib, symbol);                                      \
        if (var == NULL) return fail(err, err_len, "missing " symbol, 0); \
    } while (0)

int pqvrf_cuda_init(const char *ptx, char *name, int name_len, char *err, int err_len) {
    const char *const cuda_names[] = {"libcuda.so.1", "libcuda.so", NULL};
    void *cuda = open_first(cuda_names);
    if (cuda == NULL) return fail(err, err_len, "no nvidia driver: libcuda.so.1 not found", 0);

    LOAD(cuda, cuInit, "cuInit");
    LOAD(cuda, cuDeviceGetCount, "cuDeviceGetCount");
    LOAD(cuda, cuDeviceGet, "cuDeviceGet");
    LOAD(cuda, cuDeviceGetName, "cuDeviceGetName");
    LOAD(cuda, cuCtxCreate, "cuCtxCreate_v2");
    LOAD(cuda, cuCtxSetCurrent, "cuCtxSetCurrent");
    LOAD(cuda, cuCtxSynchronize, "cuCtxSynchronize");
    LOAD(cuda, cuModuleLoadData, "cuModuleLoadData");
    LOAD(cuda, cuModuleGetFunction, "cuModuleGetFunction");
    LOAD(cuda, cuMemAlloc, "cuMemAlloc_v2");
    LOAD(cuda, cuMemFree, "cuMemFree_v2");
    LOAD(cuda, cuMemcpyHtoD, "cuMemcpyHtoD_v2");
    LOAD(cuda, cuMemcpyDtoH, "cuMemcpyDtoH_v2");
    LOAD(cuda, cuLaunchKernel, "cuLaunchKernel");

    int rc, count = 0, device = 0;
    if ((rc = cuInit(0)) != 0) return fail(err, err_len, "cuInit failed", rc);
    if ((rc = cuDeviceGetCount(&count)) != 0 || count == 0) return fail(err, err_len, "no cuda device", rc);
    if ((rc = cuDeviceGet(&device, 0)) != 0) return fail(err, err_len, "cuDeviceGet failed", rc);
    if ((rc = cuDeviceGetName(name, name_len, device)) != 0) return fail(err, err_len, "cuDeviceGetName failed", rc);
    if ((rc = cuCtxCreate(&context, 0, device)) != 0) return fail(err, err_len, "cuCtxCreate failed", rc);

    CUmodule module;
    if ((rc = cuModuleLoadData(&module, ptx)) != 0) return fail(err, err_len, "the nvidia driver does not load the kernel, it may be too old", rc);
    if ((rc = cuModuleGetFunction(&subtree_fn, module, "subtree")) != 0) return fail(err, err_len, "no subtree kernel", rc);
    if ((rc = cuModuleGetFunction(&reduce_fn, module, "reduce")) != 0) return fail(err, err_len, "no reduce kernel", rc);
    if ((rc = cuMemAlloc(&pre_dev, 7 * sizeof(u64))) != 0) return fail(err, err_len, "cuMemAlloc failed", rc);
    return 0;
}

static int launch(CUfunction fn, unsigned int count, void **params) {
    unsigned int block = count < 256 ? count : 256;
    unsigned int grid = (count + block - 1) / block;
    return cuLaunchKernel(fn, grid, 1, 1, block, 1, 1, 0, NULL, params, NULL);
}

int pqvrf_cuda_run(const u64 *pre, int depth, int subtree_height, u64 *out, char *err, int err_len) {
    int rc;
    int top = depth - subtree_height;
    size_t subtrees = (size_t)1 << top;
    size_t size = 2 * subtrees * 32;
    if ((rc = cuCtxSetCurrent(context)) != 0) return fail(err, err_len, "cuCtxSetCurrent failed", rc);
    if (nodes_size != size) {
        if (nodes_size != 0) cuMemFree(nodes_dev);
        nodes_size = 0;
        if ((rc = cuMemAlloc(&nodes_dev, size)) != 0) return fail(err, err_len, "cuMemAlloc failed", rc);
        nodes_size = size;
    }
    if ((rc = cuMemcpyHtoD(pre_dev, pre, 7 * sizeof(u64))) != 0) return fail(err, err_len, "cuMemcpyHtoD failed", rc);

    size_t offsets[64];
    size_t offset = 0;
    for (int k = 0; k <= top; k++) {
        offsets[k] = offset;
        offset += subtrees >> k;
    }

    unsigned int parts = subtrees >= 8 ? 8 : 1;
    unsigned int per = (unsigned int)(subtrees / parts);
    unsigned int subh = (unsigned int)subtree_height;
    for (unsigned int part = 0; part < parts; part++) {
        unsigned int base = part * per;
        void *params[] = {&pre_dev, &nodes_dev, &base, &per, &subh};
        if ((rc = launch(subtree_fn, per, params)) != 0) return fail(err, err_len, "the subtree kernel failed to launch", rc);
        if ((rc = cuCtxSynchronize()) != 0) return fail(err, err_len, "the subtree kernel failed", rc);
    }
    for (int k = 0; k < top; k++) {
        unsigned int n = (unsigned int)(subtrees >> (k + 1));
        CUdeviceptr in = nodes_dev + offsets[k] * 32;
        CUdeviceptr to = nodes_dev + offsets[k + 1] * 32;
        void *params[] = {&in, &to, &n};
        if ((rc = launch(reduce_fn, n, params)) != 0) return fail(err, err_len, "the reduce kernel failed to launch", rc);
    }
    if ((rc = cuCtxSynchronize()) != 0) return fail(err, err_len, "the reduce kernel failed", rc);

    if ((rc = cuMemcpyDtoH(out, nodes_dev, 32)) != 0) return fail(err, err_len, "cuMemcpyDtoH failed", rc);
    for (int k = 0; k < top; k++) {
        if ((rc = cuMemcpyDtoH(out + 4 * (k + 1), nodes_dev + (offsets[k] + 1) * 32, 32)) != 0) return fail(err, err_len, "cuMemcpyDtoH failed", rc);
    }
    if ((rc = cuMemcpyDtoH(out + 4 * (top + 1), nodes_dev + offsets[top] * 32, 32)) != 0) return fail(err, err_len, "cuMemcpyDtoH failed", rc);
    return 0;
}
