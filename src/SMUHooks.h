// SMUHooks.h — перенаправление запросов приложения к *.gameloft.com на локальный сервер.
//  * NSURLProtocol (NSURLConnection + NSURLSession.sharedSession) + подмешивание протокола в
//    NSURLSessionConfiguration (default/ephemeral) и +sessionWithConfiguration:delegate:delegateQueue:
//  * dyld-interpose для getaddrinfo / gethostbyname / connect (нативные сокеты, curl и т.п.)
#import <Foundation/Foundation.h>

void SMUInstallHooks(void);

@interface SMUURLProtocol : NSURLProtocol
@end
