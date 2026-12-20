// AdBlock.m v4 - Qinlin Open Door 5.3.4
// Flutter channel hook + DNS interpose + QLSafeCheck bypass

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
    static const char *exact[] = {
        "reloadad", "showad", "closead", "loadad",
        "showreward", "loadsplash", "showsplash",
        "loadsplashad", "showsplashad",
        "loadinterstitial", "loadinterstitial2", "loadiosrewardvideoad",
        "q_splash_show", "resetadratio",
        "clearqadxcache", "updateadsswitch", "biddingresultprint",
        NULL
    };
    for (int i = 0; exact[i]; i++) {
        NSString *k = [NSString stringWithUTF8String:exact[i]];
        if ([m isEqualToString:k]) return YES;
    }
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

static int (*ABOrig_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **) = NULL;
static struct hostent *(*ABOrig_gethostbyname)(const char *) = NULL;
static __thread int AB_dns_depth = 0;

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
        "gdt.qq.com", "gdtimg.com", "adsmind.gdtimg.com",
        "e.qq.com", "ad.qq.com", "tanx.com",
        NULL
    };
    for (int i = 0; kws[i]; i++) {
        if (strstr(buf, kws[i])) return YES;
    }
    return NO;
}

static void ABResolveDNSOriginals(void) {
    if (ABOrig_getaddrinfo && ABOrig_gethostbyname) return;
    void *h = dlopen("/usr/lib/libSystem.B.dylib", RTLD_LAZY | RTLD_NOLOAD);
    if (!h) h = dlopen("/usr/lib/libSystem.B.dylib", RTLD_LAZY);
    if (h) {
        if (!ABOrig_getaddrinfo) {
            void *p = dlsym(h, "getaddrinfo");
            if (p && p != (void *)&getaddrinfo)
                ABOrig_getaddrinfo = (int (*)(const char *, const char *, const struct addrinfo *, struct addrinfo **))p;
        }
        if (!ABOrig_gethostbyname) {
            void *q = dlsym(h, "gethostbyname");
            if (q && q != (void *)&gethostbyname)
                ABOrig_gethostbyname = (struct hostent *(*)(const char *))q;
        }
    }
    if (!ABOrig_getaddrinfo) {
        void *p = dlsym(RTLD_DEFAULT, "getaddrinfo");
        if (p && p != (void *)&getaddrinfo)
            ABOrig_getaddrinfo = (int (*)(const char *, const char *, const struct addrinfo *, struct addrinfo **))p;
    }
    if (!ABOrig_gethostbyname) {
        void *q = dlsym(RTLD_DEFAULT, "gethostbyname");
        if (q && q != (void *)&gethostbyname)
            ABOrig_gethostbyname = (struct hostent *(*)(const char *))q;
    }
}

static int AB_getaddrinfo(const char *node, const char *service,
                          const struct addrinfo *hints, struct addrinfo **res) {
    if (AB_dns_depth == 0 && node && ABHostIsAd(node)) {
        NSLog(@"[AdBlock] DNS blocked: %s", node);
        return EAI_NONAME;
    }
    if (!ABOrig_getaddrinfo) ABResolveDNSOriginals();
    if (!ABOrig_getaddrinfo) return EAI_FAIL;
    AB_dns_depth++;
    int r = ABOrig_getaddrinfo(node, service, hints, res);
    AB_dns_depth--;
    return r;
}

static struct hostent *AB_gethostbyname(const char *name) {
    if (AB_dns_depth == 0 && name && ABHostIsAd(name)) {
        NSLog(@"[AdBlock] DNS blocked(ghbn): %s", name);
        return NULL;
    }
    if (!ABOrig_gethostbyname) ABResolveDNSOriginals();
    if (!ABOrig_gethostbyname) return NULL;
    AB_dns_depth++;
    struct hostent *r = ABOrig_gethostbyname(name);
    AB_dns_depth--;
    return r;
}

__attribute__((used, section("__DATA,__interpose")))
static struct { const void *replacement; const void *replacee; } _interpose_getaddrinfo = {
    (const void *)&AB_getaddrinfo, (const void *)&getaddrinfo
};

__attribute__((used, section("__DATA,__interpose")))
static struct { const void *replacement; const void *replacee; } _interpose_gethostbyname = {
    (const void *)&AB_gethostbyname, (const void *)&gethostbyname
};

static NSString *ABGetStringProperty(id obj, NSString *key) {
    if (!obj) return nil;
    id v = nil;
    @try { v = [obj valueForKey:key]; } @catch (__unused NSException *e) {}
    if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) return (NSString *)v;
    return nil;
}

typedef void (^ABFlutterResult)(id _Nullable result);
typedef void (^ABHandler)(id call, ABFlutterResult result);

static void (*ABOrig_setMethodCallHandler)(id, SEL, id) = NULL;

static void ABReplyBlocked(NSString *method, NSString *channel, ABFlutterResult result) {
    NSLog(@"[AdBlock] blocked method=%@ on channel=%@", method, channel);
    if (result) result(nil);
}

static void ABHooked_setMethodCallHandler(id self, SEL _cmd, id handler) {
    NSString *channel = ABGetStringProperty(self, @"name");

    if (ABIsAdChannel(channel)) {
        ABHandler fake = ^(id call, ABFlutterResult result) {
            NSString *method = ABGetStringProperty(call, @"method");
            ABReplyBlocked(method, channel, result);
        };
        if (ABOrig_setMethodCallHandler) ABOrig_setMethodCallHandler(self, _cmd, [fake copy]);
        return;
    }

    if (handler && ABOrig_setMethodCallHandler) {
        ABHandler orig = (ABHandler)[handler copy];
        NSString *ch = channel ? [channel copy] : @"";
        ABHandler wrapper = ^(id call, ABFlutterResult result) {
            NSString *method = ABGetStringProperty(call, @"method");
            if (ABIsAdMethod(method)) {
                ABReplyBlocked(method, ch, result);
                return;
            }
            orig(call, result);
        };
        ABOrig_setMethodCallHandler(self, _cmd, [wrapper copy]);
        return;
    }
    if (ABOrig_setMethodCallHandler) ABOrig_setMethodCallHandler(self, _cmd, handler);
}

static void ABInstallFlutterHook(void) {
    if (ABOrig_setMethodCallHandler) return;
    Class cls = objc_getClass("FlutterMethodChannel");
    if (!cls) return;
    Method m = class_getInstanceMethod(cls, NSSelectorFromString(@"setMethodCallHandler:"));
    if (!m) return;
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
    @try { ABResolveDNSOriginals(); } @catch (__unused NSException *e) {}
    @try { ABInstallSafeCheckHook(); } @catch (__unused NSException *e) {}
    @try { ABInstallFlutterHook(); } @catch (__unused NSException *e) {}
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        @try {
            if (!ABOrig_setMethodCallHandler) ABInstallFlutterHook();
            ABInstallSafeCheckHook();
        } @catch (__unused NSException *e) {}
    });
    NSLog(@"[AdBlock] dylib v4 loaded");
}
