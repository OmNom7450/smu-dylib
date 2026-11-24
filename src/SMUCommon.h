// SMUCommon.h — общие утилиты: конфиг, лог, поиск ресурсов, список перенаправляемых хостов.
#import <Foundation/Foundation.h>

#define SMU_DEFAULT_HTTP_PORT 8080
#define SMU_DEFAULT_TLS_PORT  8443

#ifdef __cplusplus
extern "C" {
#endif

// Читает необязательный smu_mock.json из бандла приложения. Вызывать один раз при старте.
void SMULoadConfig(void);
NSDictionary *SMUConfig(void);

// Путь к ресурсу в бандле: сначала в корне, затем в подпапке smu_server/.
NSString *SMUResourcePath(NSString *fileName);

// Порты, на которых реально слушает сервер (0 = не запущен / TLS выключен).
uint16_t SMUHttpPort(void);
uint16_t SMUTlsPort(void);
void SMUSetPorts(uint16_t http, uint16_t tls);

// Хост относится к "мёртвым" доменам (gameloft.com и *.gameloft.com + hosts из конфига)?
BOOL SMUHostIsRedirected(NSString *host);
BOOL SMUHostIsRedirectedC(const char *host);
BOOL SMUHostIsLoopback(NSString *host);

// Пишет строку в лог только один раз (для диагностики: имена хостов, адреса подключений).
void SMULogOnce(NSString *key);
void SMULogFlush(void); // дождаться записи лога (для диагностики перед рискованными вызовами)

// Лог: NSLog + файл Documents/smu_mock.log
void SMULog(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);

#ifdef __cplusplus
}
#endif
