#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static int kernel(uint32_t step, uint32_t code, uint32_t secret) {
    for (uint32_t d = 0; d < 3u; d++) {
        uint32_t cand = ((step + d) ^ secret) * 2654435761u;
        if ((cand % 1000000u) == code) return 1;
    }
    return 0;
}
int main(void) {
    uint32_t ok = 0;
    for (uint32_t i = 0; i < 3000u; i++) {
        uint32_t c = (((i + 1u) ^ 0x7777u) * 2654435761u) % 1000000u;
        ok += (uint32_t)kernel(i, c, 0x7777u);
    }
    printf("out=%u\n", ok);
    return 0;
}
