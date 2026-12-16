#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static int kernel(uint32_t msg, uint32_t mac, uint32_t key) {
    uint32_t inner = (msg ^ (key ^ 0x36363636u)) + 0x9e37u;
    uint32_t outer = (inner ^ (key ^ 0x5c5c5c5cu)) - 0x1357u;
    return ((outer ^ mac) == 0u);
}
int main(void) {
    uint32_t ok = 0;
    for (uint32_t i = 0; i < 5000u; i++) {
        uint32_t k = 0xabcdef01u;
        uint32_t m = ((i ^ (k ^ 0x36363636u)) + 0x9e37u) ^ (k ^ 0x5c5c5c5cu);
        ok += (uint32_t)kernel(i, m - 0x1357u, k);
    }
    printf("out=%u\n", ok);
    return 0;
}
