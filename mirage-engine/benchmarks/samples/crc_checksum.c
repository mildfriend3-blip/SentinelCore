#include <stdint.h>
#include <stdio.h>

static uint32_t mix_hash(uint32_t x, uint32_t y) {
    uint32_t h = (x ^ 0x9e3779b9u) + (y << 6) + (y >> 2);
    h ^= (h >> 16);
    h += (h << 3);
    h ^= (h >> 11);
    return h;
}

int main(void) {
    uint32_t acc = 0x12345678u;
    for (uint32_t i = 0; i < 200000u; i++) {
        acc = mix_hash(acc, i ^ (i * 17u + 31u));
    }
    printf("checksum=%08x\n", acc);
    return 0;
}
