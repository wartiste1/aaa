//
//  AdBlock.m
//  亲邻开门 5.3.4 去广告 dylib (TrollStore 注入)
//
//  原理：swizzle FlutterMethodChannel 的 -setMethodCallHandler:
//  对纯广告 channel 注入一个"空 handler"，Dart 层所有广告方法调用
//  立即拿到 null 结果，走 App 自带的 allSplashLoadFail 降级逻辑，
//  广告请求根本不会发出，广告不展示、不卡死。
//
//  保留：qinlin_method_channel / qinlin_common / qinlin_service 等业务
//  channel 完全不受影响（开门/登录/推送正常）。
//

#import <Foundation/Foundation.h>
#import <objc/runtime.h>

#pragma mark - 广告 Channel 判定（只拦纯广告 channel）

static BOOL ABIsAdChannel(id name) {
    if (![name isKindOfClass:[NSString class]]) return NO;
    NSString *lower = [(NSString *)name lowercaseString];
    if ([lower isEqualToString:@"qinlin_union_ad"] ||
        [lower isEqualToString:@"qinlin_union_ad/2"] ||
        [lower isEqualToString:@"qinlin_common_banner"]) {
        return YES;
    }
    return NO;
}

#pragma mark - Swizzle setMethodCallHandler:

typedef void (^ABFlutterResult)(id _Nullable);

static void (*ABOrig_setMethodCallHandler)(id, SEL, id) = NULL;

static void ABHooked_setMethodCallHandler(id self, SEL _cmd, id handler) {
    NSString *name = nil;
    @try {
        name = [self valueForKey:@"name"];
    } @catch (__unused NSException *e) {}

    if (ABIsAdChannel(name)) {
        // 空 handler：所有广告方法直接返回 nil 结果
        id fakeHandler = ^(id call, ABFlutterResult result) {
            NSString *method = nil;
            @try {
                method = [call valueForKey:@"method"];
            } @catch (__unused NSException *e) {}
            NSLog(@"[AdBlock] blocked %@ on %@", method ?: @"?", name);
            if (result) result(nil);
        };
        if (ABOrig_setMethodCallHandler) {
            ABOrig_setMethodCallHandler(self, _cmd, fakeHandler);
        }
        NSLog(@"[AdBlock] hooked ad channel: %@", name);
    } else {
        if (ABOrig_setMethodCallHandler) {
            ABOrig_setMethodCallHandler(self, _cmd, handler);
        }
    }
}

static void ABInstall(void) {
    Class cls = objc_getClass("FlutterMethodChannel");
    if (!cls) return;  // 类尚未加载，等待延迟重试
    SEL sel = NSSelectorFromString(@"setMethodCallHandler:");
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    ABOrig_setMethodCallHandler = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)ABHooked_setMethodCallHandler);
    NSLog(@"[AdBlock] installed on FlutterMethodChannel");
}

__attribute__((constructor)) static void ABInit(void) {
    ABInstall();
    // 保险：Flutter 类可能稍后注册，延迟再试
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        if (!ABOrig_setMethodCallHandler) ABInstall();
    });
    NSLog(@"[AdBlock] dylib loaded");
}
