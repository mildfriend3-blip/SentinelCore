#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static int kernel(uint32_t key, uint32_t checksum) {
    uint32_t t = (key ^ 0xDEADu) + ((key & 0xffu) * 13u);
    if ((t % 97u) != (checksum % 97u)) return 0;
    return ((t - checksum) & 0xfu) == 0u;
}
int main(void) {
    uint32_t ok = 0;
    for (uint32_t i = 0; i < 5000u; i++) {
        uint32_t t = (i ^ 0xDEADu) + ((i & 0xffu) * 13u);
        ok += (uint32_t)kernel(i, t - (i & 1u));
    }
    printf("out=%u\n", ok);
    return 0;
}
