#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <string.h>
#include "pq_vrf_metal.h"

static id<MTLDevice> device;
static id<MTLComputePipelineState> subtreePipeline;
static id<MTLComputePipelineState> reducePipeline;
static id<MTLCommandQueue> queue;
static id<MTLBuffer> nodes;
static id<MTLBuffer> laneBuffer;
static NSUInteger nodesLength;

static int fail(char *err, int err_len, NSString *message) {
    strlcpy(err, message.UTF8String, err_len);
    return 1;
}

int pqvrf_metal_init(const char *source, char *name, int name_len, char *err, int err_len) {
    @autoreleasepool {
        device = MTLCreateSystemDefaultDevice();
        if (device == nil) {
            return fail(err, err_len, @"no metal device");
        }
        NSError *error = nil;
        id<MTLLibrary> library = [device newLibraryWithSource:[NSString stringWithUTF8String:source] options:nil error:&error];
        if (library == nil) {
            return fail(err, err_len, error.localizedDescription);
        }
        subtreePipeline = [device newComputePipelineStateWithFunction:[library newFunctionWithName:@"subtree"] error:&error];
        if (subtreePipeline == nil) {
            return fail(err, err_len, error.localizedDescription);
        }
        reducePipeline = [device newComputePipelineStateWithFunction:[library newFunctionWithName:@"reduce"] error:&error];
        if (reducePipeline == nil) {
            return fail(err, err_len, error.localizedDescription);
        }
        queue = [device newCommandQueue];
        laneBuffer = [device newBufferWithLength:14 * 4 options:MTLResourceStorageModeShared];
        strlcpy(name, device.name.UTF8String, name_len);
        return 0;
    }
}

int pqvrf_metal_run(const uint32_t *lanes, int depth, int subtree_height, uint32_t *out, char *err, int err_len) {
    @autoreleasepool {
        int top = depth - subtree_height;
        NSUInteger subtrees = (NSUInteger)1 << top;
        NSUInteger length = 2 * subtrees * 32;
        if (nodes == nil || nodesLength != length) {
            nodes = [device newBufferWithLength:length options:MTLResourceStorageModeShared];
            nodesLength = length;
            if (nodes == nil) {
                return fail(err, err_len, @"could not allocate the tree buffer");
            }
        }
        memcpy(laneBuffer.contents, lanes, 14 * 4);

        NSUInteger offsets[64];
        NSUInteger offset = 0;
        for (int k = 0; k <= top; k++) {
            offsets[k] = offset;
            offset += subtrees >> k;
        }

        id<MTLCommandBuffer> commands = [queue commandBuffer];
        NSUInteger parts = subtrees >= 8 ? 8 : 1;
        NSUInteger per = subtrees / parts;
        for (NSUInteger part = 0; part < parts; part++) {
            id<MTLComputeCommandEncoder> encoder = [commands computeCommandEncoder];
            [encoder setComputePipelineState:subtreePipeline];
            [encoder setBuffer:laneBuffer offset:0 atIndex:0];
            [encoder setBuffer:nodes offset:0 atIndex:1];
            uint32_t base = (uint32_t)(part * per);
            [encoder setBytes:&base length:4 atIndex:2];
            NSUInteger group = MIN(MIN((NSUInteger)256, subtreePipeline.maxTotalThreadsPerThreadgroup), per);
            [encoder dispatchThreads:MTLSizeMake(per, 1, 1) threadsPerThreadgroup:MTLSizeMake(group, 1, 1)];
            [encoder endEncoding];
        }
        for (int k = 0; k < top; k++) {
            NSUInteger n = subtrees >> (k + 1);
            id<MTLComputeCommandEncoder> encoder = [commands computeCommandEncoder];
            [encoder setComputePipelineState:reducePipeline];
            [encoder setBuffer:nodes offset:offsets[k] * 32 atIndex:0];
            [encoder setBuffer:nodes offset:offsets[k + 1] * 32 atIndex:1];
            [encoder dispatchThreads:MTLSizeMake(n, 1, 1) threadsPerThreadgroup:MTLSizeMake(MIN((NSUInteger)256, n), 1, 1)];
            [encoder endEncoding];
        }
        [commands commit];
        [commands waitUntilCompleted];
        if (commands.error != nil) {
            return fail(err, err_len, commands.error.localizedDescription);
        }

        const uint32_t *words = nodes.contents;
        memcpy(out, words, 32);
        for (int k = 0; k < top; k++) {
            memcpy(out + 8 * (k + 1), words + (offsets[k] + 1) * 8, 32);
        }
        memcpy(out + 8 * (top + 1), words + offsets[top] * 8, 32);
        return 0;
    }
}
