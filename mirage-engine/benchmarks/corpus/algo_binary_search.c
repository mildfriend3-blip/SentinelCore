#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static int kernel(const int32_t *a, int n, int32_t target) {
    int lo = 0, hi = n - 1;
    while (lo <= hi) {
        int mid = lo + ((hi - lo) >> 1);
        if (a[mid] == target) return mid;
        if (a[mid] < target) lo = mid + 1; else hi = mid - 1;
    }
    return -1;
}
int main(void) {
    int32_t arr[64];
    for (int i = 0; i < 64; i++) arr[i] = i * 3 + 5;
    int32_t sum = 0;
    for (int i = 0; i < 200; i++) sum += kernel(arr, 64, i);
    printf("out=%d\n", sum);
    return 0;
}
