// SMULocalMock.m — точка входа dylib. Запускается автоматически при загрузке образа.
#import <Foundation/Foundation.h>
#import "SMUCommon.h"
#import "SMUServer.h"
#import "SMUHooks.h"

__attribute__((constructor))
static void SMULocalMockInit(void) {
    @autoreleasepool {
        SMULoadConfig();
        if (!SMUServerStart()) {
            SMULog(@"server did not start; hooks NOT installed (requests go to the network as usual)");
            return;
        }
        SMUInstallHooks();
        SMULog(@"ready. bundle=%@", [[NSBundle mainBundle] bundleIdentifier]);
    }
}
