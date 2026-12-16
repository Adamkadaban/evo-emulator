/*
 * Firmware-observed TI-84 Evo SHA-256 block engine.
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Compression is an original implementation of FIPS 180-4, sections 4.1.2,
 * 4.2.2, 5.3.3 and 6.2.2. BL2 provides padding and big-endian numeric words.
 * MMIO evidence: BL2 0xADC4/0xB0B0 submission, 0x94F0 polling, 0xAF86 readout.
 * Timing, reset and rejection policy are experimental, not silicon claims.
 */
#include "qemu/osdep.h"
#include "evo-sha256.h"
#include "qemu/bitops.h"
#include "qemu/timer.h"

#define SHA256_BASE 0x50002000
#define SHA256_BLOCK_NS 1000u
#define SHA256_BUSY 0x800

struct EvoSHA256 {
    MemoryRegion mmio;
    EvoSHA256Unsupported unsupported;
    void *opaque;
    QEMUTimer ready_timer;
    uint32_t input[16];
    uint32_t chain[8];
    unsigned input_words;
    bool busy;
    bool ready;
    bool chain_valid;
};

static const uint32_t sha256_initial[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

static const uint32_t sha256_round[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static void sha256_compress(EvoSHA256 *s)
{
    uint32_t schedule[64];
    uint32_t a = s->chain[0], b = s->chain[1];
    uint32_t c = s->chain[2], d = s->chain[3];
    uint32_t e = s->chain[4], f = s->chain[5];
    uint32_t g = s->chain[6], h = s->chain[7];

    memcpy(schedule, s->input, sizeof(s->input));
    for (unsigned i = 16; i < ARRAY_SIZE(schedule); i++) {
        uint32_t x = schedule[i - 15], y = schedule[i - 2];
        uint32_t sigma0 = ror32(x, 7) ^ ror32(x, 18) ^ (x >> 3);
        uint32_t sigma1 = ror32(y, 17) ^ ror32(y, 19) ^ (y >> 10);

        schedule[i] = schedule[i - 16] + sigma0 + schedule[i - 7] + sigma1;
    }
    for (unsigned i = 0; i < ARRAY_SIZE(schedule); i++) {
        uint32_t sum1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t choose = (e & f) ^ (~e & g);
        uint32_t temp1 = h + sum1 + choose + sha256_round[i] + schedule[i];
        uint32_t sum0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = sum0 + majority;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }
    s->chain[0] += a;
    s->chain[1] += b;
    s->chain[2] += c;
    s->chain[3] += d;
    s->chain[4] += e;
    s->chain[5] += f;
    s->chain[6] += g;
    s->chain[7] += h;
}

static MemTxResult sha256_fail(EvoSHA256 *s, hwaddr offset, unsigned size,
                              bool write, MemTxAttrs attrs, const char *reason)
{
    return s->unsupported(s->opaque, SHA256_BASE + offset, size, write,
                          attrs, reason);
}

static void sha256_complete(void *opaque)
{
    EvoSHA256 *s = opaque;

    sha256_compress(s);
    memset(s->input, 0, sizeof(s->input));
    s->input_words = 0;
    s->chain_valid = true;
    s->busy = false;
    s->ready = true;
}

static MemTxResult sha256_read(void *opaque, hwaddr offset, uint64_t *value,
                              unsigned size, MemTxAttrs attrs)
{
    EvoSHA256 *s = opaque;

    if (size != 4 || (offset & 3)) {
        return sha256_fail(s, offset, size, false, attrs,
                           "sha256-access-width-or-alignment");
    }
    if (!attrs.unspecified && (!attrs.secure || attrs.user)) {
        return sha256_fail(s, offset, size, false, attrs,
                           "sha256-nonsecure-or-unprivileged");
    }
    if (offset == 0) {
        *value = s->busy ? SHA256_BUSY : 0;
        return MEMTX_OK;
    }
    if (offset >= 0x60 && offset <= 0x7c) {
        if (!s->ready) {
            return sha256_fail(s, offset, size, false, attrs,
                               "sha256-digest-not-ready");
        }
        *value = s->chain[(offset - 0x60) / 4];
        return MEMTX_OK;
    }
    return sha256_fail(s, offset, size, false, attrs,
                       "sha256-unsupported-register-read");
}

static MemTxResult sha256_write(void *opaque, hwaddr offset, uint64_t value,
                               unsigned size, MemTxAttrs attrs)
{
    EvoSHA256 *s = opaque;

    if (size != 4 || (offset & 3)) {
        return sha256_fail(s, offset, size, true, attrs,
                           "sha256-access-width-or-alignment");
    }
    if (!attrs.unspecified && (!attrs.secure || attrs.user)) {
        return sha256_fail(s, offset, size, true, attrs,
                           "sha256-nonsecure-or-unprivileged");
    }
    if (s->busy) {
        return sha256_fail(s, offset, size, true, attrs,
                           "sha256-write-while-busy");
    }
    if (offset >= 0x10 && offset <= 0x4c) {
        if (offset != 0x10 + 4 * s->input_words) {
            return sha256_fail(s, offset, size, true, attrs,
                               "sha256-input-order");
        }
        s->input[s->input_words++] = value;
        s->ready = false;
        return MEMTX_OK;
    }
    if (offset != 0) {
        return sha256_fail(s, offset, size, true, attrs,
                           "sha256-unsupported-register-write");
    }
    if (value != 0xa && value != 0xe) {
        return sha256_fail(s, offset, size, true, attrs,
                           "sha256-unsupported-command");
    }
    if (s->input_words != ARRAY_SIZE(s->input)) {
        return sha256_fail(s, offset, size, true, attrs,
                           "sha256-incomplete-block");
    }
    if (value == 0xe && !s->chain_valid) {
        return sha256_fail(s, offset, size, true, attrs,
                           "sha256-continuation-before-first");
    }
    if (value == 0xa) {
        memcpy(s->chain, sha256_initial, sizeof(s->chain));
    }
    s->ready = false;
    s->busy = true;
    timer_mod(&s->ready_timer,
              qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + SHA256_BLOCK_NS);
    return MEMTX_OK;
}

static const MemoryRegionOps sha256_ops = {
    .read_with_attrs = sha256_read,
    .write_with_attrs = sha256_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

void evo_sha256_reset(EvoSHA256 *s)
{
    timer_del(&s->ready_timer);
    memset(s->input, 0, sizeof(s->input));
    memset(s->chain, 0, sizeof(s->chain));
    s->input_words = 0;
    s->busy = false;
    s->ready = false;
    s->chain_valid = false;
}

EvoSHA256 *evo_sha256_create(Object *owner, MemoryRegion *memory,
                           EvoSHA256Unsupported unsupported, void *opaque)
{
    EvoSHA256 *s = g_new0(EvoSHA256, 1);

    s->unsupported = unsupported;
    s->opaque = opaque;
    timer_init_ns(&s->ready_timer, QEMU_CLOCK_VIRTUAL, sha256_complete, s);
    evo_sha256_reset(s);
    memory_region_init_io(&s->mmio, owner, &sha256_ops, s,
                          "evo.sha256-candidate", 0x1000);
    memory_region_add_subregion(memory, SHA256_BASE, &s->mmio);
    fprintf(stderr, "EVO_MODEL {\"device\":\"sha256\","
            "\"contract\":\"BL2-observed-raw-block-compression\","
            "\"hardware_verified\":false,\"block_latency_ns\":%u,"
            "\"timing\":\"unverified-fixed-virtual\","
            "\"padding\":\"guest\",\"irq_wired\":false}\n",
            SHA256_BLOCK_NS);
    return s;
}

void evo_sha256_destroy(EvoSHA256 *s)
{
    timer_del(&s->ready_timer);
    timer_deinit(&s->ready_timer);
    /* QOM may finalize the owned region before the machine finalizer runs. */
    if (s->mmio.container) {
        memory_region_del_subregion(s->mmio.container, &s->mmio);
    }
    object_unparent(OBJECT(&s->mmio));
    g_free(s);
}
