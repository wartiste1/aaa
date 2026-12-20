//
//  AdBlock.m  v2  (Qinlin Open Door 5.3.4, TrollStore)
//  - FlutterMethodChannel hook (ad channels + ad-like method names on any channel)
//  - getaddrinfo / gethostbyname interpose for ad domains
//  - QLSafeCheck environment-check bypass
//
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <netdb.h>
#import <dlfcn.h>
#import <string.h>
#import <ctype.h>

static BOOL ABIsAdChannel(NSString *name) {
    if (![name isKindOfClass:[NSString class]]) return NO;
    NSString *l = name.lowercaseString;
    if ([l isEqualToString:@"qinlin_union_ad"]) return YES;
    if ([l isEqualToString:@"qinlin_union_ad/2"]) return YES;
    if ([l isEqualToString:@"qinlin_common_banner"]) return YES;
    if ([l rangeOfString:@"union_ad"].location != NSNotFound) return YES;
    if ([l rangeOfString:@"common_banner"].location != NSNotFound) return YES;
    return NO;
}

static BOOL ABIsAdMethod(NSString *method) {
    if (![method isKindOfClass:[NSString class]]) return NO;
    NSString *m = method.lowercaseString;
    // exact matches (short names: avoid false positives on business methods)
    static const char *exact[] = {
        "reloadad", "showad", "closead", "loadad",
        "showreward", "loadsplash", "showsplash", "loadsplashad", "showsplashad",
        "loadinterstitial", "loadinterstitial2", "loadiosrewardvideoad",
        "q_splash_show", "resetadratio", "inittoponsdk", "clearqadxcache",
        "updateadsswitch", "biddingresultprint",
        NULL
    };
    for (int i = 0; exact[i]; i++) {
        NSString *k = [NSString stringWithUTF8String:exact[i]];
        if ([m isEqualToString:k]) return YES;
    }
    // prefix matches (clearly ad-only namespaces)
    static const char *pfx[] = {
        "showsplash", "loadsplash", "showreward", "loadiosreward",
        "loadinterstitial", "showinterstitial", "showfullscreen", "loadfullscreen",
        "q_splash_show", "loadunionad", "showunionad",
        NULL
    };
    for (int i = 0; pfx[i]; i++) {
        NSString *k = [NSString stringWithUTF8String:pfx[i]];
        if ([m hasPrefix:k]) return YES;
    }
    return NO;
}

static BOOL ABHostIsAd(const char *host) {
    if (!host) return NO;
    char buf[256];
    size_t n = strlen(host);
    if (n >= sizeof(buf)) n = sizeof(buf) - 1;
    for (size_t i = 0; i < n; i++) buf[i] = (char)tolower((unsigned char)host[i]);
    buf[n] = 0;
    static const char *kws[] = {
        "qinlinad.com", "qinlindmp.com", "qadp.qinlinkeji.com",
        "yfanads.com", "yfanads.cn", "adwangmai.com", "wangmai.adsdk",
        "snssdk.com", "toutiaocloud.net", "toutiaocloud.com",
        "mon.toutiao.com", "monsetting.toutiao.com", "byteplusapi.com",
        "pangolin-sdk-toutiao.com", "pglstatp-toutiao.com",
        "mobads", "baidustatic.com", "kuaishou.com", "kuaishou.cn", "kuaishou.top",
        "dsp.ads.umeng.com", "adx.ads.umeng.com",
        "gdt.qq.com", "gdtimg.com", "adsmind.gdtimg.com", "e.qq.com", "ad.qq.com", "tanx.com",
        NULL
    };
    for (int i = 0; kws[i]; i++) {
        if (strstr(buf, kws[i])) return YES;
    }
    return NO;
}

static int (*ABOrig_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **) = NULL;

static int AB_getaddrinfo(const char *node, const char *service,
                          const struct addrinfo *hints, struct addrinfo **res) {
    if (node && ABHostIsAd(node)) {
        NSLog(@"[AdBlock] DNS blocked: %s", node);
        return EAI_NONAME;
    }
    if (!ABOrig_getaddrinfo) {
        ABOrig_getaddrinfo = (int (*)(const char *, const char *, const struct addrinfo *, struct addrinfo **))
            dlsym(RTLD_NEXT, "getaddrinfo");
    }
    if (!ABOrig_getaddrinfo) return EAI_FAIL;
    return ABOrig_getaddrinfo(node, service, hints, res);
}

static struct hostent *(*ABOrig_gethostbyname)(const char *) = NULL;

static struct hostent *AB_gethostbyname(const char *name) {
    if (name && ABHostIsAd(name)) {
        NSLog(@"[AdBlock] DNS blocked(ghbn): %s", name);
        return NULL;
    }
    if (!ABOrig_gethostbyname) {
        ABOrig_gethostbyname = (struct hostent *(*)(const char *))dlsym(RTLD_NEXT, "gethostbyname");
    }
    if (!ABOrig_gethostbyname) return NULL;
    return ABOrig_gethostbyname(name);
}

__attribute__((used))
static struct { const void *replacement; const void *replacee; } _interpose_getaddrinfo
__attribute__((section("__DATA,__interpose"))) = {
    (const void *)&AB_getaddrinfo, (const void *)&getaddrinfo
};

__attribute__((used))
static struct { const void *replacement; const void *replacee; } _interpose_gethostbyname
__attribute__((section("__DATA,__interpose"))) = {
    (const void *)&AB_gethostbyname, (const void *)&gethostbyname
};

static NSString *ABGetStringProperty(id obj, NSString *kvcKey, const char *needle) {
    if (!obj) return nil;
    id v = nil;
    @try { v = [obj valueForKey:kvcKey]; } @catch (__unused NSException *e) {}
    if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) return (NSString *)v;

    Class c = [obj class];
    while (c && c != [NSObject class]) {
        unsigned int cnt = 0;
        Ivar *ivs = class_copyIvarList(c, &cnt);
        if (ivs) {
            for (unsigned int i = 0; i < cnt; i++) {
                const char *tn = ivar_getTypeEncoding(ivs[i]);
                if (!tn || tn[0] != '@') continue;
                const char *nm = ivar_getName(ivs[i]);
                if (!nm) continue;
                if (strstr(nm, needle) == NULL) continue;
                id x = object_getIvar(obj, ivs[i]);
                if ([x isKindOfClass:[NSString class]] && [(NSString *)x length] > 0) {
                    v = x;
                    break;
                }
            }
            free(ivs);
        }
        if (v) break;
        c = class_getSuperclass(c);
    }
    return [v isKindOfClass:[NSString class]] ? (NSString *)v : nil;
}

typedef void (^ABFlutterResult)(id _Nullable result);
typedef void (^ABHandler)(id call, ABFlutterResult result);

static void (*ABOrig_setMethodCallHandler)(id, SEL, id) = NULL;

static void ABReplyBlocked(NSString *method, NSString *channel, ABFlutterResult result) {
    NSLog(@"[AdBlock] blocked method=%@ on channel=%@", method, channel);
    if (!result) return;
    Class fe = NSClassFromString(@"FlutterError");
    SEL s = NSSelectorFromString(@"errorWithCode:message:details:");
    Method me = class_getClassMethod(fe, s);
    IMP f = me ? method_getImplementation(me) : NULL;
    if (fe && f) {
        id (*fn)(id, SEL, id, id, id) = (id (*)(id, SEL, id, id, id))(void *)f;
        id err = fn(fe, s, @"AD_BLOCKED", @"blocked by AdBlock", nil);
        if (err) {
            result(err);
            return;
        }
    }
    result(nil);
}

static void ABHooked_setMethodCallHandler(id self, SEL _cmd, id handler) {
    NSString *channel = ABGetStringProperty(self, @"name", "name");

    if (ABIsAdChannel(channel)) {
        ABHandler fake = ^(id call, ABFlutterResult result) {
            NSString *method = ABGetStringProperty(call, @"method", "method");
            ABReplyBlocked(method, channel, result);
        };
        if (ABOrig_setMethodCallHandler) ABOrig_setMethodCallHandler(self, _cmd, [fake copy]);
        return;
    }

    if (handler && ABOrig_setMethodCallHandler) {
        ABHandler orig = (ABHandler)[handler copy];
        NSString *ch = [channel copy];
        ABHandler wrapper = ^(id call, ABFlutterResult result) {
            NSString *method = ABGetStringProperty(call, @"method", "method");
            if (ABIsAdMethod(method)) {
                ABReplyBlocked(method, ch, result);
                return;
            }
            orig(call, result);
        };
        (void)orig;
        ABOrig_setMethodCallHandler(self, _cmd, [wrapper copy]);
        return;
    }
    if (ABOrig_setMethodCallHandler) ABOrig_setMethodCallHandler(self, _cmd, handler);
}

static void ABInstallFlutterHook(void) {
    Class cls = objc_getClass("FlutterMethodChannel");
    if (!cls) return;
    SEL sel = NSSelectorFromString(@"setMethodCallHandler:");
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    if (ABOrig_setMethodCallHandler) return;
    ABOrig_setMethodCallHandler = (void (*)(id, SEL, id))method_getImplementation(m);
    method_setImplementation(m, (IMP)ABHooked_setMethodCallHandler);
    NSLog(@"[AdBlock] FlutterMethodChannel hook installed");
}

static BOOL ABRetYES(id self, SEL _cmd) { return YES; }
static BOOL ABRetNO(id self, SEL _cmd) { return NO; }
static BOOL ABRetYES1(id self, SEL _cmd, id arg) { return YES; }

static void ABSwizzleClassMethod(Class cls, NSString *name, IMP imp) {
    SEL sel = NSSelectorFromString(name);
    if (!sel) return;
    Method m = class_getClassMethod(cls, sel);
    if (m) {
        method_setImplementation(m, imp);
        NSLog(@"[AdBlock] QLSafeCheck swizzled: %@", name);
    }
}

static void ABInstallSafeCheckHook(void) {
    Class cls = objc_getClass("QLSafeCheck");
    if (!cls) return;
    ABSwizzleClassMethod(cls, @"isSafeSystem", (IMP)ABRetYES);
    ABSwizzleClassMethod(cls, @"checkCodeSignWithProvisionID:", (IMP)ABRetYES1);
    ABSwizzleClassMethod(cls, @"isJailbroken", (IMP)ABRetNO);
    ABSwizzleClassMethod(cls, @"isJailbroken1", (IMP)ABRetNO);
    ABSwizzleClassMethod(cls, @"isJailbroken2", (IMP)ABRetNO);
    ABSwizzleClassMethod(cls, @"isJailbroken3", (IMP)ABRetNO);
    ABSwizzleClassMethod(cls, @"isInjectDylib", (IMP)ABRetNO);
    ABSwizzleClassMethod(cls, @"checkDebugger", (IMP)ABRetNO);
    ABSwizzleClassMethod(cls, @"checkMach_O", (IMP)ABRetNO);
}

__attribute__((constructor)) static void ABInit(void) {
    ABInstallSafeCheckHook();
    ABInstallFlutterHook();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        if (!ABOrig_setMethodCallHandler) ABInstallFlutterHook();
        ABInstallSafeCheckHook();
    });
    NSLog(@"[AdBlock] dylib v3 loaded");
}
