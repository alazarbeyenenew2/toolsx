// Freestanding 32-bit test program for the decompiler (no libc).
int add(int a, int b) { return a + b; }
int factorial(int n) { if (n <= 1) return 1; return n * factorial(n - 1); }
int sum_array(const int *a, int n) { int t = 0; for (int i = 0; i < n; i++) t += a[i]; return t; }
int max3(int a, int b, int c) { int m = a; if (b > m) m = b; if (c > m) m = c; return m; }
unsigned count_bits(unsigned x) { unsigned c = 0; while (x) { c += x & 1; x >>= 1; } return c; }
int classify(int x) { if (x < 0) return -1; else if (x == 0) return 0; else return 1; }
void _start(void) {
  int v[4] = {3, 1, 4, 1};
  volatile int r = add(factorial(5), sum_array(v, 4)) + max3(4, 9, 2) + (int)count_bits(0xF0) + classify(-3);
  (void)r;
  for (;;) {}
}
