#ifndef PSP2_TOOLING_SULPHA_TITLE_H
#define PSP2_TOOLING_SULPHA_TITLE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Native title ABI for VitaSDK's SceSulpha_stub and SceSulpha_stub_weak. */
typedef void (*SceSulphaCallback)(void *);

typedef struct SceSulphaConfig {
    SceSulphaCallback notify_callback;
    uint32_t port;           /* Vita uses the native DECI4p transport. */
    uint32_t bookmark_count; /* Bookmark capacity between updates. */
} SceSulphaConfig;

int sceSulphaNetworkInit(void);
int sceSulphaNetworkShutdown(void);
int sceSulphaGetDefaultConfig(SceSulphaConfig *config);
int sceSulphaGetNeededMemory(const SceSulphaConfig *config, uint32_t *bytes);
int sceSulphaInit(const SceSulphaConfig *config, void *buffer, uint32_t bytes);
int sceSulphaUpdate(void);
int sceSulphaShutdown(void);
int sceSulphaSetBookmark(const uint8_t *name, int32_t id);

#ifdef __cplusplus
}
#endif

#endif
