/* Exercise native ScePerf counters in one VitaSDK title thread. */
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <psp2/kernel/clib.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/perf.h>
#include <psp2/sysmodule.h>

static int failed(const char *operation, int result)
{
    if (result < 0)
        sceClibPrintf("razor-title-pmon: %s returned 0x%08x\n", operation, (unsigned)result);
    return result < 0;
}

static int read_argument(const char *argument, uint32_t limit, uint32_t *value)
{
    if (argument[0] < '0' || argument[0] > '9')
        return 0;
    char *end;
    errno = 0;
    unsigned long parsed = strtoul(argument, &end, 0);
    if (errno || *end || parsed > limit)
        return 0;
    *value = (uint32_t)parsed;
    return 1;
}

typedef struct {
    SceUID ready, go, done, exit;
    uint32_t increments;
    uint64_t start, stop;
    int error, cancelled;
} PmonWorker;

static void increment(uint32_t count, uint64_t *start, uint64_t *stop, int *error)
{
    *start = scePerfGetTimebaseValue();
    for (uint32_t i = 0; i < count; i++) {
        if (failed("software increment", scePerfArmPmonSoftwareIncrement(1))) {
            *error = 1;
            break;
        }
    }
    *stop = scePerfGetTimebaseValue();
}

static int worker_main(SceSize size, void *argument)
{
    if (size != sizeof(PmonWorker *))
        return 1;
    PmonWorker *worker = *(PmonWorker **)argument;
    sceKernelSignalSema(worker->ready, 1);
    if (sceKernelWaitSema(worker->go, 1, NULL) < 0 || worker->cancelled)
        return 1;
    increment(worker->increments, &worker->start, &worker->stop, &worker->error);
    sceKernelSignalSema(worker->done, 1);
    sceKernelWaitSema(worker->exit, 1, NULL);
    return worker->error;
}

static int measure(SceUID tid, uint32_t initial, uint32_t increments, PmonWorker *worker)
{
    const unsigned counter = 0;
    const unsigned cycle_counter = 31;
    uint32_t before, after, cycles;
    if (failed("reset", scePerfArmPmonReset(tid)) ||
        failed("select software increment", scePerfArmPmonSelectEvent(tid, counter, SCE_PERF_ARM_PMON_SOFT_INCREMENT)) ||
        failed("set", scePerfArmPmonSetCounterValue(tid, counter, initial)) ||
        failed("get initial", scePerfArmPmonGetCounterValue(tid, counter, &before)) ||
        failed("start", scePerfArmPmonStart(tid)))
        return 1;

    int error = 0;
    uint64_t start = 0, stop = 0;
    if (worker) {
        worker->cancelled = 0;
        SceUInt timeout = 5000000;
        if (failed("release PMON worker", sceKernelSignalSema(worker->go, 1))) {
            worker->cancelled = 1;
            error = 1;
        } else if (failed("wait for PMON worker", sceKernelWaitSema(worker->done, 1, &timeout))) {
            error = 1;
        } else {
            start = worker->start;
            stop = worker->stop;
            error = worker->error;
        }
    } else {
        increment(increments, &start, &stop, &error);
    }
    error |= failed("stop", scePerfArmPmonStop(tid));
    if (error || failed("get final", scePerfArmPmonGetCounterValue(tid, counter, &after)) ||
        failed("get cycles", scePerfArmPmonGetCounterValue(tid, cycle_counter, &cycles)))
        return 1;

    const uint32_t frequency_mhz = scePerfGetTimebaseFrequency();
    sceClibPrintf("razor-title-pmon: {\"seed\":%u,\"increments\":%u,\"before\":%u,\"after\":%u,"
                  "\"cycles\":%u,\"pa_start\":%llu,\"pa_stop\":%llu,\"pa_mhz\":%u,\"thread\":%u}\n",
                  (unsigned)initial, (unsigned)increments, (unsigned)before, (unsigned)after,
                  (unsigned)cycles, (unsigned long long)start, (unsigned long long)stop,
                  (unsigned)frequency_mhz, (unsigned)tid);
    return before != initial || after - before != increments || !cycles || stop <= start || !frequency_mhz;
}

static int measure_worker(uint32_t initial, uint32_t increments)
{
    PmonWorker worker = {
        .ready = sceKernelCreateSema("pmon-ready", 0, 0, 1, NULL),
        .go = sceKernelCreateSema("pmon-go", 0, 0, 1, NULL),
        .done = sceKernelCreateSema("pmon-done", 0, 0, 1, NULL),
        .exit = sceKernelCreateSema("pmon-exit", 0, 0, 1, NULL),
        .increments = increments,
        .cancelled = 1,
    };
    int error = 1;
    if (!failed("create PMON ready semaphore", worker.ready) &&
        !failed("create PMON start semaphore", worker.go) &&
        !failed("create PMON completion semaphore", worker.done) &&
        !failed("create PMON worker exit semaphore", worker.exit)) {
        SceUID thread = sceKernelCreateThread("pmon-worker", worker_main, 0x10000100, 16384, 0, 0, NULL);
        if (!failed("create PMON worker", thread)) {
            PmonWorker *argument = &worker;
            if (!failed("start PMON worker", sceKernelStartThread(thread, sizeof(argument), &argument))) {
                SceUInt timeout = 5000000;
                if (!failed("wait for PMON worker start", sceKernelWaitSema(worker.ready, 1, &timeout)))
                    error = measure(thread, initial, increments, &worker);
                if (worker.cancelled)
                    sceKernelSignalSema(worker.go, 1);
                sceKernelSignalSema(worker.exit, 1);
                error |= failed("join PMON worker", sceKernelWaitThreadEnd(thread, NULL, NULL));
            }
            error |= failed("delete PMON worker", sceKernelDeleteThread(thread));
        }
    }
    if (worker.ready >= 0)
        error |= failed("delete PMON ready semaphore", sceKernelDeleteSema(worker.ready));
    if (worker.go >= 0)
        error |= failed("delete PMON start semaphore", sceKernelDeleteSema(worker.go));
    if (worker.done >= 0)
        error |= failed("delete PMON completion semaphore", sceKernelDeleteSema(worker.done));
    if (worker.exit >= 0)
        error |= failed("delete PMON exit semaphore", sceKernelDeleteSema(worker.exit));
    return error;
}

int main(int argc, char **argv)
{
    uint32_t initial = UINT32_MAX - 15;
    uint32_t increments = 32;
    const char seed_option[] = "--pmon-seed=";
    const char count_option[] = "--pmon-increments=";
    int worker = 0;
    for (int i = 1; i < argc; i++) {
        const char *argument = argv[i];
        int valid = 1;
        if (!strncmp(argument, seed_option, sizeof(seed_option) - 1))
            valid = read_argument(argument + sizeof(seed_option) - 1, UINT32_MAX, &initial);
        else if (!strncmp(argument, count_option, sizeof(count_option) - 1))
            valid = read_argument(argument + sizeof(count_option) - 1, 1000000, &increments) && increments;
        else if (!strcmp(argument, "--pmon-worker"))
            worker = 1;
        else if (!strncmp(argument, "--pmon-", 7))
            valid = 0;
        if (!valid) {
            sceClibPrintf("razor-title-pmon: choose --pmon-seed=N, --pmon-increments=N (1..1000000), or --pmon-worker\n");
            return 2;
        }
    }
    if (failed("load ScePerf", sceSysmoduleLoadModule(SCE_SYSMODULE_PERF)))
        return 1;
    int error = worker ? measure_worker(initial, increments)
                       : measure(SCE_PERF_ARM_PMON_THREAD_ID_SELF, initial, increments, NULL);
    error |= failed("unload ScePerf", sceSysmoduleUnloadModule(SCE_SYSMODULE_PERF));
    return error;
}
