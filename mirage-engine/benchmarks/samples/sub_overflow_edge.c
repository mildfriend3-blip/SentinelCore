#include <limits.h>
#include <stdint.h>
#include <stdio.h>

__attribute__((noinline))
static int32_t edge_step(int32_t a, int32_t b) {
    int32_t d = a - b;
    int32_t s = a + b;
    return (d ^ s) - (a & b);
}

int main(void) {
    int32_t cases[][2] = {
        {0, 0},
        {INT32_MAX, 1},
        {INT32_MIN, -1},
        {-123456, 78910},
        {0x55555555, 0x2AAAAAAA},
    };
    uint32_t acc = 0;
    for (int i = 0; i < 5; i++) {
        acc = (acc * 33u) ^ (uint32_t)edge_step(cases[i][0], cases[i][1]);
    }
    printf("edge_acc=%08x\n", acc);
    return 0;
}
