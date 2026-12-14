/* Known-source PE fixture for ownership and label checks.
 *
 * Built without a Windows toolchain: compiled freestanding for x86-64 and
 * converted to PE with `objcopy -O pei-x86-64` (see build_ownership_fixture.sh).
 * Nothing here is executed; MALHOUND only reads the bytes.
 *
 * The shapes are deliberate:
 *   alpha / beta   two functions with an identical cold path and an
 *                  identical tail, which -O2 may tail-merge into one shared
 *                  block reached from both. Ownership of that block is
 *                  genuinely ambiguous and the source says so.
 *   gamma          a loop, so a block has a back edge inside one function.
 *   delta          calls gamma, so a direct call edge crosses functions.
 */
static int helper(int a, int b) { return a * 3 + b; }

int alpha(int x) {
    if (x > 100) return -1;
    return helper(x, 7);
}

int beta(int x) {
    if (x > 100) return -1;
    return helper(x, 9);
}

int gamma(int n) {
    int s = 0;
    for (int i = 0; i < n; i++) s += i * 2;
    return s;
}

int delta(int n) { return gamma(n) + alpha(n); }

void _start(void) {
    volatile int r = alpha(3) + beta(4) + delta(5);
    (void)r;
    for (;;) { }
}
