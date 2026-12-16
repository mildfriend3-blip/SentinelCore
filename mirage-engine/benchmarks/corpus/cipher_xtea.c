#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static void kernel(uint32_t *v0, uint32_t *v1) {
    uint32_t sum = 0, delta = 0x9e3779b9u, k[4] = {1u, 2u, 3u, 4u};
    for (int i = 0; i < 16; i++) {
        *v0 += (((*v1 << 4) ^ (*v1 >> 5)) + *v1) ^ (sum + k[sum & 3u]);
        sum += delta;
        *v1 += (((*v0 << 4) ^ (*v0 >> 5)) + *v0) ^ (sum + k[(sum >> 11) & 3u]);
    }
}
int main(void) {
    uint32_t a = 0x12345678u, b = 0x9abcdef0u;
    for (int i = 0; i < 1000; i++) kernel(&a, &b);
    printf("out=%08x%08x\n", a, b);
    return 0;
}
