/*
 * Explicit virtual entropy, not physical TRNG, identity, UID or HUK replay.
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Signed consumers: 0x100B5550 setup, 0x100B0CF8 polling,
 * 0x100B2A3E six-word readout, 0x100B157C stop/ack.
 */
#include "qemu/osdep.h"
#include <glib/gstdio.h>
#include "evo-trng.h"
#include "crypto/random.h"
#include "hw/core/sysbus.h"
#include "migration/blocker.h"
#include "migration/vmstate.h"
#include "qapi/error.h"
#include "qemu/bswap.h"
#include "qemu/error-report.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "qobject/qdict.h"
#include "qobject/qjson.h"

#define TYPE_EVO_TRNG "evo-virtual-trng"
OBJECT_DECLARE_SIMPLE_TYPE(EvoTRNG, EVO_TRNG)

#define TRNG_BASE 0x5010a000
#define TRNG_BATCH_BYTES 24
#define TRNG_BATCH_NS 10000
#define TRNG_FIXTURE_MAX (TRNG_BATCH_BYTES * 65536)
#define TRNG_READY 1
#define TRNG_FAILED 2

typedef enum TrngFault {
    FAULT_NONE,
    FAULT_PROVIDER,
    FAULT_EVENT2,
    FAULT_EVENT3,
    FAULT_READBACK,
} TrngFault;

struct EvoTRNG {
    SysBusDevice parent_obj;
    MemoryRegion mmio;
    QEMUTimer timer;
    Error *migration_blocker;
    EvoTRNGUnsupported unsupported;
    void *opaque;
    uint8_t *fixture;
    size_t fixture_size;
    size_t fixture_offset;
    bool fixture_source;
    TrngFault fault;
    uint32_t words[6];
    uint32_t count;
    uint32_t selector;
    uint32_t ratio;
    uint32_t status;
    unsigned configured;
    unsigned events;
    bool enabled;
    bool pending;
    bool stopped;
    bool cleared;
    uint64_t batches;
    uint64_t provider_failures;
};

static const char *trng_source(EvoTRNG *s)
{
    return s->fixture_source ? "immutable-synthetic-fixture" : "host-csprng";
}

static MemTxResult trng_fail(EvoTRNG *s, hwaddr offset, unsigned size,
                            bool write, MemTxAttrs attrs, const char *reason)
{
    return s->unsupported(s->opaque, TRNG_BASE + offset, size, write,
                          attrs, reason);
}

static void trng_retire(EvoTRNG *s)
{
    timer_del(&s->timer);
    s->pending = false;
    s->status = 0;
    memset(s->words, 0, sizeof(s->words));
}

static void trng_complete(void *opaque)
{
    EvoTRNG *s = opaque;
    uint8_t bytes[TRNG_BATCH_BYTES] = { 0 };
    Error *err = NULL;
    const char *failure = NULL;

    if (!s->enabled || !s->pending) {
        return;
    }
    s->pending = false;
    if (s->fault == FAULT_EVENT2 || s->fault == FAULT_EVENT3) {
        unsigned limit = s->fault == FAULT_EVENT2 ? 12 : 50;

        s->status = s->events++ < limit ?
                    (s->fault == FAULT_EVENT2 ? 4 : 8) : TRNG_FAILED;
        return;
    }
    if (s->fault == FAULT_PROVIDER) {
        failure = "injected-provider-failure";
    } else if (s->fixture_source) {
        if (s->fixture_offset == s->fixture_size) {
            failure = "fixture-eof";
        } else {
            memcpy(bytes, s->fixture + s->fixture_offset, sizeof(bytes));
            s->fixture_offset += sizeof(bytes);
        }
    } else if (qcrypto_random_bytes(bytes, sizeof(bytes), &err) < 0) {
        failure = "host-csprng-failure";
    }
    if (failure) {
        memset(bytes, 0, sizeof(bytes));
        s->status = TRNG_FAILED;
        s->provider_failures++;
        if ((s->provider_failures & (s->provider_failures - 1)) == 0) {
            if (err) {
                error_report_err(err);
                err = NULL;
            }
            fprintf(stderr, "EVO_ENTROPY {\"source\":\"%s\","
                    "\"completed_batches\":%" PRIu64 ","
                    "\"provider_failures\":%" PRIu64 ",\"failure\":\"%s\"}\n",
                    trng_source(s), s->batches, s->provider_failures, failure);
        }
        /* Repeated errors retain failure status and bounded logging. */
        error_free(err);
        return;
    }
    for (unsigned i = 0; i < ARRAY_SIZE(s->words); i++) {
        s->words[i] = ldl_le_p(bytes + 4 * i);
    }
    memset(bytes, 0, sizeof(bytes));
    s->batches++;
    s->status = TRNG_READY;
    /* Logarithmically bounded provenance; never log sample values. */
    if ((s->batches & (s->batches - 1)) == 0) {
        fprintf(stderr, "EVO_ENTROPY {\"source\":\"%s\","
                "\"completed_batches\":%" PRIu64 ",\"batch_bytes\":24}\n",
                trng_source(s), s->batches);
    }
}

static void trng_schedule(EvoTRNG *s)
{
    s->pending = true;
    timer_mod(&s->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + TRNG_BATCH_NS);
}

static MemTxResult trng_read(void *opaque, hwaddr offset, uint64_t *value,
                            unsigned size, MemTxAttrs attrs)
{
    EvoTRNG *s = opaque;

    if (size != 4 || (offset & 3)) {
        return trng_fail(s, offset, size, false, attrs,
                         "trng-access-width-or-alignment");
    }
    if (!attrs.unspecified && (!attrs.secure || attrs.user)) {
        return trng_fail(s, offset, size, false, attrs,
                         "trng-nonsecure-or-unprivileged");
    }
    switch (offset) {
    case 0x104:
        *value = s->status;
        return MEMTX_OK;
    case 0x130:
        *value = s->count ^ (s->fault == FAULT_READBACK ? 1u : 0u);
        return MEMTX_OK;
    case 0x138:
        *value = s->ratio;
        return MEMTX_OK;
    default:
        if (offset >= 0x114 && offset <= 0x128) {
            if (s->status != TRNG_READY) {
                return trng_fail(s, offset, size, false, attrs,
                                 "trng-data-not-ready");
            }
            *value = s->words[(offset - 0x114) / 4];
            return MEMTX_OK;
        }
        return trng_fail(s, offset, size, false, attrs,
                         "trng-unsupported-register-read");
    }
}

static MemTxResult trng_write(void *opaque, hwaddr offset, uint64_t value,
                             unsigned size, MemTxAttrs attrs)
{
    EvoTRNG *s = opaque;
    static const uint32_t counts[] = { 200, 200, 300, 100 };

    if (size != 4 || (offset & 3)) {
        return trng_fail(s, offset, size, true, attrs,
                         "trng-access-width-or-alignment");
    }
    if (!attrs.unspecified && (!attrs.secure || attrs.user)) {
        return trng_fail(s, offset, size, true, attrs,
                         "trng-nonsecure-or-unprivileged");
    }
    if (offset == 0x12c && value == 0) {
        trng_retire(s);
        s->enabled = false;
        s->stopped = true;
        s->cleared = false;
        return MEMTX_OK;
    }
    if (offset == 0x108) {
        if (value == UINT32_MAX) {
            trng_retire(s);
            s->cleared = s->stopped && !s->enabled;
            return MEMTX_OK;
        }
        if (value == 4 || value == 8) {
            if (s->status & value) {
                s->status &= ~value;
                trng_schedule(s);
            }
            return MEMTX_OK;
        }
        goto bad_value;
    }
    if (offset == 0x12c && value == 1) {
        bool valid = !s->enabled && s->stopped && s->cleared &&
                     s->configured == 15 && s->count == counts[s->selector];

        trng_retire(s);
        if (!valid) {
            return trng_fail(s, offset, size, true, attrs,
                             "trng-start-without-supported-configuration");
        }
        s->enabled = true;
        s->stopped = false;
        s->cleared = false;
        s->events = 0;
        trng_schedule(s);
        return MEMTX_OK;
    }
    if (s->enabled) {
        return trng_fail(s, offset, size, true, attrs,
                         "trng-configuration-while-enabled");
    }
    switch (offset) {
    case 0x130:
        s->count = value;
        s->configured |= 1;
        return MEMTX_OK;
    case 0x10c:
        if (value > 3) {
            goto bad_value;
        }
        s->selector = value;
        s->configured |= 2;
        return MEMTX_OK;
    case 0x138:
        if (value != 10) {
            goto bad_value;
        }
        s->ratio = value;
        s->configured |= 4;
        return MEMTX_OK;
    case 0x100:
        if (value != 0xffffffc5) {
            goto bad_value;
        }
        s->configured |= 8;
        return MEMTX_OK;
    case 0x12c:
        goto bad_value;
    default:
        return trng_fail(s, offset, size, true, attrs,
                         "trng-unsupported-register-write");
    }
bad_value:
    return trng_fail(s, offset, size, true, attrs,
                     "trng-unsupported-control-value");
}

static const MemoryRegionOps trng_ops = {
    .read_with_attrs = trng_read,
    .write_with_attrs = trng_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static uint8_t *trng_load_file(const char *path, size_t max, size_t alignment,
                              size_t *length)
{
#ifdef _WIN32
    int fd = g_open(path, O_RDONLY | O_BINARY | O_NOINHERIT, 0);
#else
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
#endif
    struct stat st;
    uint8_t *data;
    size_t done = 0;
    uint8_t extra;
    ssize_t got;

    if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 || st.st_size > max || st.st_size % alignment) {
        error_report("TRNG input must be a nonempty bounded regular file "
                     "with valid block alignment");
        exit(1);
    }
    *length = st.st_size;
    data = g_malloc(*length + 1);
    while (done < *length) {
        got = read(fd, data + done, *length - done);
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got <= 0) {
            error_report("TRNG input changed or could not be read");
            exit(1);
        }
        done += got;
    }
    do {
        got = read(fd, &extra, 1);
    } while (got < 0 && errno == EINTR);
    close(fd);
    if (got != 0) {
        error_report("TRNG input changed or could not be read");
        exit(1);
    }
    data[*length] = 0;
    return data;
}

static void trng_load_profile(EvoTRNG *s, const char *path)
{
    size_t length;
    g_autofree uint8_t *text = trng_load_file(path, 8192, 1, &length);
    QObject *object;
    QDict *root;
    const char *kind, *source, *fixture, *fault;
    const QDictEntry *entry;

    if (memchr(text, 0, length)) {
        error_report("TRNG profile contains an embedded NUL");
        exit(1);
    }
    object = qobject_from_json((char *)text, &error_fatal);
    root = qobject_to(QDict, object);
    kind = root ? qdict_get_try_str(root, "kind") : NULL;
    source = root ? qdict_get_try_str(root, "source") : NULL;
    if (!kind || strcmp(kind, "virtual-entropy") || !source ||
        (strcmp(source, "host-csprng") && strcmp(source, "fixture"))) {
        error_report("TRNG profile requires kind virtual-entropy and "
                     "source host-csprng or fixture");
        exit(1);
    }
    for (entry = qdict_first(root); entry; entry = qdict_next(root, entry)) {
        const char *key = qdict_entry_key(entry);

        if (strcmp(key, "kind") && strcmp(key, "source") &&
            strcmp(key, "fixture-file") && strcmp(key, "fault")) {
            error_report("TRNG profile contains an unsupported field");
            exit(1);
        }
    }
    s->fixture_source = !strcmp(source, "fixture");
    fixture = qdict_get_try_str(root, "fixture-file");
    if (s->fixture_source) {
        if (!fixture || !g_path_is_absolute(fixture)) {
            error_report("TRNG fixture source requires absolute fixture-file");
            exit(1);
        }
        s->fixture = trng_load_file(fixture, TRNG_FIXTURE_MAX,
                                    TRNG_BATCH_BYTES, &s->fixture_size);
    } else if (qdict_haskey(root, "fixture-file")) {
        error_report("TRNG host source forbids fixture-file");
        exit(1);
    }
    fault = qdict_get_try_str(root, "fault");
    if (qdict_haskey(root, "fault") && !fault) {
        error_report("TRNG fault must be a string");
        exit(1);
    }
    if (!fault || !strcmp(fault, "none")) {
        s->fault = FAULT_NONE;
    } else if (!strcmp(fault, "provider-failure")) {
        s->fault = FAULT_PROVIDER;
    } else if (!strcmp(fault, "event2")) {
        s->fault = FAULT_EVENT2;
    } else if (!strcmp(fault, "event3")) {
        s->fault = FAULT_EVENT3;
    } else if (!strcmp(fault, "readback-mismatch")) {
        s->fault = FAULT_READBACK;
    } else {
        error_report("TRNG profile contains an unsupported fault");
        exit(1);
    }
    fprintf(stderr, "EVO_MODEL {\"device\":\"trng\","
            "\"source\":\"%s\",\"fault\":\"%s\","
            "\"contract\":\"signed-six-word-entropy-consumer\","
            "\"hardware_verified\":false,\"physical_ip\":\"unproven\","
            "\"batch_bytes\":24,\"batch_latency_ns\":%u,"
            "\"timing\":\"unverified-fixed-virtual\","
            "\"reset\":\"unverified-retire-without-fixture-rewind\","
            "\"fixture_bytes\":%zu,\"fixture_limit_bytes\":%u,"
            "\"irq_policy\":\"quiet-unwired\",\"irq_wired\":false,"
            "\"physical_entropy_capture\":false,\"identity_material\":false,"
            "\"provider\":\"%s\"}\n",
            trng_source(s), fault ? fault : "none", TRNG_BATCH_NS,
            s->fixture_size, TRNG_FIXTURE_MAX,
            s->fixture_source ? "immutable-memory-snapshot" :
                                "qcrypto_random_bytes");
    qobject_unref(object);
}

static void trng_reset(DeviceState *dev)
{
    EvoTRNG *s = EVO_TRNG(dev);

    trng_retire(s);
    s->count = s->selector = s->ratio = 0;
    s->configured = s->events = 0;
    s->enabled = s->stopped = s->cleared = false;
    /* Never replay already consumed fixture entropy on guest reset. */
}

static void trng_realize(DeviceState *dev, Error **errp)
{
    EvoTRNG *s = EVO_TRNG(dev);

    if (!s->unsupported) {
        error_setg(errp, "TRNG requires explicit board/profile construction");
        return;
    }
    error_setg(&s->migration_blocker,
               "experimental Evo entropy state cannot be migrated");
    if (migrate_add_blocker(&s->migration_blocker, errp) < 0) {
        return;
    }
    trng_reset(dev);
}

static void trng_unrealize(DeviceState *dev)
{
    EvoTRNG *s = EVO_TRNG(dev);

    trng_retire(s);
    migrate_del_blocker(&s->migration_blocker);
}

static void trng_init(Object *obj)
{
    EvoTRNG *s = EVO_TRNG(obj);

    timer_init_ns(&s->timer, QEMU_CLOCK_VIRTUAL, trng_complete, s);
    memory_region_init_io(&s->mmio, obj, &trng_ops, s,
                          "evo.virtual-trng", 0x1000);
    sysbus_init_mmio(SYS_BUS_DEVICE(s), &s->mmio);
}

static void trng_finalize(Object *obj)
{
    EvoTRNG *s = EVO_TRNG(obj);

    timer_del(&s->timer);
    timer_deinit(&s->timer);
    g_free(s->fixture);
}

static const VMStateDescription trng_vmstate = {
    .name = TYPE_EVO_TRNG,
    .unmigratable = true,
};

static void trng_class_init(ObjectClass *oc, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);

    dc->realize = trng_realize;
    dc->unrealize = trng_unrealize;
    dc->user_creatable = false;
    dc->vmsd = &trng_vmstate;
    device_class_set_legacy_reset(dc, trng_reset);
}

static const TypeInfo trng_type = {
    .name = TYPE_EVO_TRNG,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(EvoTRNG),
    .instance_init = trng_init,
    .instance_finalize = trng_finalize,
    .class_init = trng_class_init,
};

static void trng_register_types(void)
{
    type_register_static(&trng_type);
}
type_init(trng_register_types)

EvoTRNG *evo_trng_create(Object *owner, MemoryRegion *memory,
                         const char *profile, EvoTRNGUnsupported unsupported,
                         void *opaque)
{
    EvoTRNG *s = EVO_TRNG(qdev_new(TYPE_EVO_TRNG));

    s->unsupported = unsupported;
    s->opaque = opaque;
    trng_load_profile(s, profile);
    object_property_add_child(owner, "trng", OBJECT(s));
    /* Keep a board reference even if QOM unparents the child first. */
    sysbus_realize(SYS_BUS_DEVICE(s), &error_fatal);
    memory_region_add_subregion(memory, TRNG_BASE, &s->mmio);
    return s;
}

void evo_trng_destroy(EvoTRNG *s)
{
    /* The device owns its region; outstanding FlatViews retain its QOM ref. */
    trng_retire(s);
    if (s->mmio.container) {
        memory_region_del_subregion(s->mmio.container, &s->mmio);
    }
    qdev_unrealize(DEVICE(s));
    object_unparent(OBJECT(s));
    object_unref(OBJECT(s));
}
