#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint32_t kernel(uint32_t n) {
    uint32_t lo = 0, hi = n < 65535u ? n : 65535u, ans = 0;
    while (lo <= hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        if (mid * mid <= n) { ans = mid; lo = mid + 1u; }
        else { if (mid == 0) break; hi = mid - 1u; }
    }
    return ans;
}
int main(void) {
    uint32_t acc = 0;
    for (uint32_t i = 0; i < 2000u; i++) acc += kernel(i * 37u + 11u);
    printf("out=%u\n", acc);
    return 0;
}
