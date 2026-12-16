#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static int kernel(uint32_t nonce, uint32_t resp, uint32_t key) {
    uint32_t expected = (nonce + key) ^ ((nonce >> 3) - (key & 0xffu));
    return (expected & 0xffffu) == (resp & 0xffffu);
}
int main(void) {
    uint32_t ok = 0;
    for (uint32_t i = 0; i < 5000u; i++) {
        uint32_t k = 0x424242u;
        uint32_t r = (i + k) ^ ((i >> 3) - (k & 0xffu));
        ok += (uint32_t)kernel(i, r + (i & 1u), k);
    }
    printf("out=%u\n", ok);
    return 0;
}
