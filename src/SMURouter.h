// SMURouter.h — выбор ответа по пути/запросу и генерация ответов-заглушек.
#import <Foundation/Foundation.h>

@interface SMUResponse : NSObject
@property (nonatomic) NSInteger status;
@property (nonatomic, copy) NSString *contentType;
@property (nonatomic, strong) NSData *body;
@end

@interface SMURouter : NSObject
// path — уже декодированный путь (без query), query — строка после '?', body — тело запроса (может быть nil).
+ (SMUResponse *)responseForMethod:(NSString *)method
                              path:(NSString *)path
                             query:(NSString *)query
                              body:(NSData *)body;
@end
