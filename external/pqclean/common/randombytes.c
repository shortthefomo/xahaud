#include "randombytes.h"
#include "xahau_pq_random.h"

#include <openssl/rand.h>
#include <stdlib.h>

static _Thread_local int (*xahau_pq_override)(uint8_t* out, size_t n);
static _Thread_local int xahau_pq_override_on;

void
xahau_pq_set_random(int (*impl)(uint8_t* out, size_t n))
{
    xahau_pq_override = impl;
    xahau_pq_override_on = 1;
}

void
xahau_pq_clear_random(void)
{
    xahau_pq_override = 0;
    xahau_pq_override_on = 0;
}

static int
rand_bytes(uint8_t* out, size_t n)
{
    while (n > 0) {
        size_t const chunk = n > 0x7fffffffu ? (size_t)0x7fffffffu : n;
        if (RAND_bytes(out, (int)chunk) != 1) {
            return -1;
        }
        out += chunk;
        n -= chunk;
    }
    return 0;
}

int
xahau_pq_random(uint8_t* out, size_t n)
{
    int (*const impl)(uint8_t*, size_t) =
        xahau_pq_override_on ? xahau_pq_override : rand_bytes;
    if (impl == 0 || impl(out, n) != 0) {
        abort();
    }
    return 0;
}

int
PQCLEAN_randombytes(uint8_t* out, size_t n)
{
    return xahau_pq_random(out, n);
}
