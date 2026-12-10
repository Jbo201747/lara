// gpuworker: tiny helper for the GPU/UAT probe.
//
// It is a standalone executable in the app bundle, not part of the app target.
// The app spawns it with --fd=N; it creates a Metal context, submits a long
// compute kernel that writes a fixed marker at the end, signals 'R' on fd N,
// and exits immediately.  The exit is the point: the task dies while the GPU
// is still running, so the kernel's UAT context removal is raced against the
// GPU translation.

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define WORKER_MARKER 0x4750554154313301ULL
#define WORKER_THREADS (1u << 20)
#define WORKER_ITERS 200000u

static NSString *worker_source(void)
{
    return @"#include <metal_stdlib>\n"
            "using namespace metal;\n"
            "kernel void lara_spin(device ulong *out [[buffer(0)]],\n"
            "                      constant ulong &v [[buffer(1)]],\n"
            "                      constant uint &iters [[buffer(2)]],\n"
            "                      uint i [[thread_position_in_grid]]) {\n"
            "  ulong x = (ulong)i + 1u;\n"
            "  for (uint k = 0; k < iters; k++) {\n"
            "    x = x * 6364136223846793005UL + 1442695040888963407UL;\n"
            "  }\n"
            "  if (i == 0) { out[0] = v; }\n"
            "}\n";
}

int main(int argc, char **argv)
{
    @autoreleasepool {
        int fd = -1;
        const char *ready = NULL;
        id<MTLDevice> dev;
        NSError *err = nil;
        id<MTLLibrary> lib;
        id<MTLFunction> fn;
        id<MTLComputePipelineState> pso;
        id<MTLCommandQueue> q;
        id<MTLBuffer> buf;
        id<MTLCommandBuffer> cb;
        id<MTLComputeCommandEncoder> enc;
        uint64_t marker = WORKER_MARKER;
        uint32_t iters = WORKER_ITERS;

        for (int i = 1; i < argc; i++) {
            int v = -1;
            if (sscanf(argv[i], "--fd=%d", &v) == 1) fd = v;
            if (strncmp(argv[i], "--ready=", 8) == 0) ready = argv[i] + 8;
        }

        dev = MTLCreateSystemDefaultDevice();
        if (!dev) {
            if (fd >= 0) { char c = 'E'; write(fd, &c, 1); close(fd); }
            return 1;
        }
        lib = [dev newLibraryWithSource:worker_source() options:nil error:&err];
        fn = lib ? [lib newFunctionWithName:@"lara_spin"] : nil;
        pso = fn ? [dev newComputePipelineStateWithFunction:fn error:&err] : nil;
        q = [dev newCommandQueue];
        buf = [dev newBufferWithLength:(NSUInteger)WORKER_THREADS * sizeof(uint64_t)
                               options:MTLResourceStorageModeShared];
        if (!lib || !fn || !pso || !q || !buf) {
            if (fd >= 0) { char c = 'E'; write(fd, &c, 1); close(fd); }
            return 1;
        }
        memset(buf.contents, 0, buf.length);

        cb = [q commandBuffer];
        enc = [cb computeCommandEncoder];
        if (!cb || !enc) {
            if (fd >= 0) { char c = 'E'; write(fd, &c, 1); close(fd); }
            return 1;
        }
        [enc setComputePipelineState:pso];
        [enc setBuffer:buf offset:0 atIndex:0];
        [enc setBytes:&marker length:sizeof(marker) atIndex:1];
        [enc setBytes:&iters length:sizeof(iters) atIndex:2];
        [enc dispatchThreads:MTLSizeMake(WORKER_THREADS, 1, 1)
            threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
        [enc endEncoding];
        [cb commit];

        if (ready) {
            FILE *f = fopen(ready, "w");
            if (f) {
                fputs("R\n", f);
                fclose(f);
            }
        }
        if (fd >= 0) {
            char c = 'R';
            write(fd, &c, 1);
            close(fd);
        }
        /* Return immediately: the process exit is the task death we want to
           race against the still-running GPU kernel. */
    }
    return 0;
}
