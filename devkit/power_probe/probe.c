#include <stdlib.h>
#include <string.h>
#include <psp2/kernel/clib.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/power.h>

static int option(const char *text, int low, int high)
{
    char *end;
    long value = strtol(text, &end, 10);
    return end == text || *end || value < low || value > high ? -1 : (int)value;
}

int main(int argc, char **argv)
{
    int samples = 20;
    int period_ms = 500;
    for (int index = 1; index < argc; ++index) {
        if (strncmp(argv[index], "samples=", 8) == 0)
            samples = option(argv[index] + 8, 1, 10000);
        else if (strncmp(argv[index], "period-ms=", 10) == 0)
            period_ms = option(argv[index] + 10, 1, 60000);
    }
    if (samples < 0 || period_ms < 0) {
        sceClibPrintf("power: expected samples=1..10000 and period-ms=1..60000\n");
        return 1;
    }
    for (int index = 0; index < samples; ++index) {
        const unsigned long long us = sceKernelGetProcessTimeWide();
        sceClibPrintf("power {\"time_us\":%llu,\"charge_pct\":%d,\"voltage_mv\":%d,"
                      "\"temperature_centi_c\":%d,\"remaining_mah\":%d,\"full_mah\":%d,"
                      "\"online\":%d,\"charging\":%d,\"arm_mhz\":%d,\"gpu_mhz\":%d}\n",
                      us, scePowerGetBatteryLifePercent(), scePowerGetBatteryVolt(),
                      scePowerGetBatteryTemp(), scePowerGetBatteryRemainCapacity(),
                      scePowerGetBatteryFullCapacity(), scePowerIsPowerOnline(),
                      scePowerIsBatteryCharging(), scePowerGetArmClockFrequency(),
                      scePowerGetGpuClockFrequency());
        if (index + 1 < samples)
            sceKernelDelayThread(period_ms * 1000);
    }
    return 0;
}
