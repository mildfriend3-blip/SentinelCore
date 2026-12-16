#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static void kernel(int32_t *a, int n) {
    for (int i = 1; i < n; i++) {
        int32_t key = a[i];
        int j = i - 1;
        while (j >= 0 && a[j] > key) { a[j + 1] = a[j]; j--; }
        a[j + 1] = key;
    }
}
int main(void) {
    int32_t arr[32];
    for (int i = 0; i < 32; i++) arr[i] = (31 - i) * 7 - 11;
    kernel(arr, 32);
    printf("out=%d:%d\n", arr[0], arr[31]);
    return 0;
}
