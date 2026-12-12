// Sample program for the Binary Explorer. Build: see samples/build.sh
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int counter = 0;
static const char *names[] = {"zero", "one", "two"};

int add(int a, int b) { return a + b; }

int factorial(int n) {
  if (n <= 1) return 1;
  return n * factorial(n - 1);
}

int sum_array(const int *arr, int n) {
  int total = 0;
  for (int i = 0; i < n; i++) total += arr[i];
  return total;
}

int max3(int a, int b, int c) {
  int m = a;
  if (b > m) m = b;
  if (c > m) m = c;
  return m;
}

unsigned count_bits(unsigned x) {
  unsigned c = 0;
  while (x) {
    c += x & 1;
    x >>= 1;
  }
  return c;
}

const char *classify(int x) {
  if (x < 0) return "negative";
  else if (x == 0) return "zero";
  else return "positive";
}

void greet(const char *who) {
  printf("Hello, %s!\n", who);
  counter++;
}

int my_strlen(const char *s) {
  int n = 0;
  while (s[n] != '\0') n++;
  return n;
}

int main(int argc, char **argv) {
  int nums[5] = {3, 1, 4, 1, 5};
  greet(argc > 1 ? argv[1] : "world");
  printf("add=%d fact=%d sum=%d\n", add(2, 3), factorial(5), sum_array(nums, 5));
  printf("max=%d bits=%u %s\n", max3(4, 9, 2), count_bits(0xF0), classify(-3));
  char *buf = malloc(32);
  if (buf == NULL) return 1;
  strcpy(buf, names[argc % 3]);
  printf("%s len=%d\n", buf, my_strlen(buf));
  free(buf);
  return counter;
}
