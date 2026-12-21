#include <stdint.h>

typedef uintptr_t up;
#define FN(addr, type) ((type)(up)(addr))

typedef struct {
    volatile uint32_t magic;
    volatile uint32_t phase;
    volatile uint32_t error;
    volatile uint32_t ticks;
} Psv1State;

Psv1State psv1_state;

static void msleep(uint32_t ms) {
    FN(0xE07190EB, void (*)(uint32_t))(ms);
}

static uint32_t create_task(const char *name, int prio, uint32_t stack_sz, void (*entry)(void *), void *arg) {
    return FN(0xE070A101, uint32_t (*)(const char *, int, uint32_t, void (*)(void *), void *))(
        name, prio, stack_sz, entry, arg);
}

static void psv1_worker(void *arg) {
    (void)arg;
    psv1_state.phase = 2;
    msleep(500);
    psv1_state.phase = 3;
    /* Add resident logic here. */
}

void psv1_post_init(void) {
    psv1_state.magic = 0x50535631; /* "PSV1" */
    psv1_state.phase = 1;
    uint32_t tid = create_task("Psv1Task", 0x18, 0x1000, psv1_worker, (void *)0);
    if (!tid || (tid & 1U)) {
        psv1_state.error = 0x106;
    }
}
