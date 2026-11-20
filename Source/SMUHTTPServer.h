// SMUHTTPServer.h - tiny loopback-only HTTP/1.1 server in plain C (POSIX sockets).
#ifndef SMU_HTTP_SERVER_H
#define SMU_HTTP_SERVER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*smu_log_fn)(const char *line);

/// Starts listening on 127.0.0.1:<port>. Returns 0 on success, -1 on failure.
int  smu_http_start(uint16_t port, smu_log_fn log);
void smu_http_stop(void);

/// Serves `filepath` for any request whose path matches `key`.
/// Matching is case-insensitive and ignores the extension and query string:
/// key "start" matches "/start", "/start.json", "/any/dir/start.php?x=1".
/// A key containing '/' (e.g. "smu/start") must match the tail of the path.
int  smu_http_add_file_route(const char *key, const char *filepath, const char *content_type);

/// Serves a fixed in-memory body (copied) for `key`.
int  smu_http_add_inline_route(const char *key, const char *body, const char *content_type);

#ifdef __cplusplus
}
#endif
#endif
