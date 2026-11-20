// SMUServer.h — минимальный HTTP/1.1 сервер на BSD-сокетах (127.0.0.1), опционально с TLS.
#import <Foundation/Foundation.h>

// Запускает слушающие сокеты синхронно (после возврата порты уже приняты), accept-циклы — в фоне.
// Возвращает NO, если HTTP-порт занять не удалось.
BOOL SMUServerStart(void);
