// SMULocalMock.h - shared constants / helpers.
#ifndef SMU_LOCAL_MOCK_H
#define SMU_LOCAL_MOCK_H

#import <Foundation/Foundation.h>

#define SMU_LOOPBACK_HOST   "127.0.0.1"
#define SMU_DEFAULT_PORT    8080
#define SMU_PORT_ATTEMPTS   10          // tries 8080 ... 8089 if the port is busy

#ifdef __cplusplus
extern "C" {
#endif

/// Port the mock server actually bound to (0 if it failed to start).
extern uint16_t SMUActivePort(void);

/// YES for gameloft.com and any *.gameloft.com host (case-insensitive).
extern BOOL SMUIsGameloftHost(const char *host);

/// Appends a line to NSLog and Documents/SMULocalMock.log.
extern void SMULog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#ifdef __cplusplus
}
#endif
#endif
