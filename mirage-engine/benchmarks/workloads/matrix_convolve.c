#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define N 48

__attribute__((noinline))
static uint32_t convolve_frame(int32_t grid[N][N], const int32_t filt[3][3]) {
    uint32_t checksum = 0x13572468u;
    for (int y = 1; y < N - 1; y++) {
        for (int x = 1; x < N - 1; x++) {
            int32_t sum = 0;
            for (int dy = -1; dy <= 1; dy++) {
                for (int dx = -1; dx <= 1; dx++) {
                    sum += grid[y + dy][x + dx] * filt[dy + 1][dx + 1];
                }
            }
            uint32_t clamped = (uint32_t)((sum ^ (sum >> 5)) + 0x5a5a5a5a);
            grid[y][x] = (int32_t)(clamped & 0x7fffff);
            checksum = (checksum * 16777619u) ^ clamped;
        }
    }
    return checksum;
}

int main(void) {
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    static int32_t grid[N][N];
    static const int32_t filt[3][3] = {{1, 2, 1}, {2, -4, 2}, {1, 2, 1}};
    for (int y = 0; y < N; y++) {
        for (int x = 0; x < N; x++) grid[y][x] = (y * 37 + x * 19) & 0xff;
    }

    uint32_t acc = 0;
    for (int f = 0; f < 2500; f++) {
        acc ^= convolve_frame(grid, filt);
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ms = ((t1.tv_sec - t0.tv_sec) * 1000.0) + ((t1.tv_nsec - t0.tv_nsec) / 1e6);
    printf("conv=%08x internal_ms=%.3f\n", acc, ms);
    return 0;
}
