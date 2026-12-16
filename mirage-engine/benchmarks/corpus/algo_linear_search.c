#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static int kernel(const int32_t *a, int n, int32_t target) {
    for (int i = 0; i < n; i++) { if (a[i] == target) return i; }
    return -1;
}
int main(void) {
    int32_t arr[48];
    for (int i = 0; i < 48; i++) arr[i] = i * 5 - 20;
    int32_t sum = 0;
    for (int i = 0; i < 200; i++) sum += kernel(arr, 48, i);
    printf("out=%d\n", sum);
    return 0;
}
