#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static int kernel(uint32_t id, uint32_t tok) {
    uint32_t expected = ((id ^ 0xA5A55A5Au) + 0x13572468u) - (id & 0xffu);
    return expected == tok;
}
int main(void) {
    uint32_t ok = 0;
    for (uint32_t i = 0; i < 5000u; i++) {
        uint32_t t = ((i ^ 0xA5A55A5Au) + 0x13572468u) - (i & 0xffu);
        ok += (uint32_t)kernel(i, t ^ (i & 1u));
    }
    printf("out=%u\n", ok);
    return 0;
}
