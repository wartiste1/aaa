// AdBlock.m v5 - Qinlin Open Door 5.3.4 (TrollStore injected dylib)
// 1. hook FlutterMethodChannel to block ad channels / ad methods
// 2. block ad domains at DNS (__interpose, failure-open for normal hosts)
// 3. bypass QLSafeCheck "unsafe environment" detection

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <netdb.h>
#import <dlfcn.h>
#import <string.h>
#import <ctype.h>

#pragma mark - ad channel / method predicates

static BOOL ABIsAdChannel(NSString *name) {
    if (![name isKindOfClass:[NSString class]]) return NO;
    NSString *l = name.lowercaseString;
    if ([l isEqualToString:@"qinlin_common_banner"]) return YES;
    if ([l rangeOfString:@"union_ad"].location != NSNotFound) return YES;
    if ([l rangeOfString:@"common_banner"].location != NSNotFound) return YES;
    return NO;
}

static BOOL ABIsAdMethod(NSString *method) {
    if (![method isKindOfClass:[NSString class]]) return NO;
    NSString *m = method.lowercaseString;
    const char *u = [m UTF8String];
    if (!u) return NO;
    static const char *exact[] = {
        "reloadad", "showad", "closead", "loadad",
        "loadsplash", "showsplash", "showsplashad", "loadsplashad",
        "loadinterstitial", "loadinterstitial2", "showinterstitial",
        "loadiosrewardvideoad", "showreward",
        "q_splash_show", "qadsplashsetting", "qadsplashsetting2",
        "clearqadxcache", "updateadsswitch", "setadlocationenable", "resetadratio",
        "biddingresultprint", "inittoponsdk", "changeenvironment",
        "showfeedbackdialog", "splashclose", "gethttpheader", "setuserportrait",
        "onadexposure", "adshow", "adfailed", "adclose", "adloaded", "adclick",
        "adrewarddidrewardeffective", "adrewarddidclickskip", "adclicklandurl",
        "jumppagescheme",
        NULL
    };
    for (int i = 0; exact[i]; i++) {
        if (strcmp(u, exact[i]) == 0) return YES;
    }
    static const char *pfx[] = {
        "showsplash", "loadsplash", "showreward", "loadiosreward",
        "loadinterstitial", "showinterstitial", "showfullscreen", "loadfullscreen",
        "q_splash_show", "loadunionad", "showunionad",
        NULL
    };
    for (int i = 0; pfx[i]; i++) {
        if (strncmp(u, pfx[i], strlen(pfx[i])) == 0) return YES;
    }
    return NO;
}

#pragma mark - DNS based ad domain blocking

typedef int (*ABGetaddrinfoFn)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
typedef struct hostent *(*ABGethostbynameFn)(const char *);

static ABGetaddrinfoFn ABOrig_getaddrinfo = NULL;
static ABGethostbynameFn ABOrig_gethostbyname = NULL;
static __thread int AB_dns_depth = 0;

static int AB_getaddrinfo(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static struct hostent *AB_gethostbyname(const char *);

__attribute__((used, section("__DATA,__interpose")))
static struct { const void *replacement; const void *replacee; } _interpose_getaddrinfo = {
    (const void *)&AB_getaddrinfo, (const void *)&getaddrinfo
};

__attribute__((used, section("__DATA,__interpose")))
static struct { const void *replacement; const void *replacee; } _interpose_gethostbyname = {
    (const void *)&AB_gethostbyname, (const void *)&gethostbyname
};

static BOOL ABDomainMatch(const char *host, const char *dom) {
    size_t hl = strlen(host);
    size_t dl = strlen(dom);
    if (hl == dl) return memcmp(host, dom, dl) == 0;
    if (hl > dl + 1 && host[hl - dl - 1] == '.' && memcmp(host + hl - dl, dom, dl) == 0) return YES;
    return NO;
}

static BOOL ABHostIsAd(const char *host) {
    if (!host || !*host) return NO;
    char buf[256];
    size_t n = strlen(host);
    if (n == 0 || n >= sizeof(buf)) return NO;
    for (size_t i = 0; i < n; i++) buf[i] = (char)tolower((unsigned char)host[i]);
    buf[n] = 0;
    static const char *doms[] = {
        "qinlinad.com", "qinlindmp.com",
        "qadp.qinlinkeji.com", "test-qadp.qinlinkeji.com",
        "yfanads.com", "yfanads.cn",
        "adwangmai.com",
        "snssdk.com", "toutiaocloud.net", "toutiaocloud.com",
        "monsetting.toutiao.com", "mon.toutiao.com", "ad.toutiao.com",
        "byteplusapi.com", "pangolin-sdk-toutiao.com", "pangolin-sdk-toutiao-b.com",
        "pglstatp-toutiao.com",
        "gdtimg.com", "adsmind.gdtimg.com", "gdt.qq.com", "e.qq.com", "ad.qq.com",
        "tanx.com",
        "cpro.baidustatic.com", "mobads.baidu.com", "mobads-logs.baidu.com",
        "kuaishou.com", "kuaishou.cn", "kuaishou.top",
        "adx.ads.umeng.com", "dsp.ads.umeng.com",
        NULL
    };
    for (int i = 0; doms[i]; i++) {
        if (ABDomainMatch(buf, doms[i])) return YES;
    }
    return NO;
}

static BOOL ABIsOwnImage(const void *p) {
    Dl_info info;
    if (dladdr(p, &info) == 0 || info.dli_fname == NULL) return NO;
    return strstr(info.dli_fname, "AdBlock") != NULL;
}

static void *ABLookupReal(const char *name, const void *selfFn) {
    static const char *paths[] = {
        "/usr/lib/libSystem.B.dylib",
        "/usr/lib/system/libsystem_info.dylib",
        "/usr/lib/system/libsystem_network.dylib",
        "/usr/lib/system/libsystem_dnssd.dylib",
        NULL
    };
    for (int i = 0; paths[i]; i++) {
        void *h = dlopen(paths[i], RTLD_LAZY | RTLD_NOLOAD);
        if (!h) h = dlopen(paths[i], RTLD_LAZY);
        if (!h) continue;
        void *p = dlsym(h, name);
        if (p && p != selfFn && !ABIsOwnImage(p)) return p;
    }
    void *p = dlsym(RTLD_DEFAULT, name);
    if (p && p != selfFn && !ABIsOwnImage(p)) return p;
    return NULL;
}

static void ABResolveDNSOriginals(void) {
    if (!ABOrig_getaddrinfo) {
        void *p = ABLookupReal("getaddrinfo", (const void *)&AB_getaddrinfo);
        if (!p) {
            void *q = (void *)_interpose_getaddrinfo.replacee;
            if (q && q != (const void *)&AB_getaddrinfo && !ABIsOwnImage(q)) p = q;
        }
        if (p) ABOrig_getaddrinfo = (ABGetaddrinfoFn)p;
    }
    if (!ABOrig_gethostbyname) {
        void *p = ABLookupReal("gethostbyname", (const void *)&AB_gethostbyname);
        if (!p) {
            void *q = (void *)_interpose_gethostbyname.replacee;
            if (q && q != (const void *)&AB_gethostbyname && !ABIsOwnImage(q)) p = q;
        }
        if (p) ABOrig_gethostbyname = (ABGethostbynameFn)p;
    }
}

static int AB_getaddrinfo(const char *node, const char *service,
                          const struct addrinfo *hints, struct addrinfo **res) {
    if (AB_dns_depth == 0 && node && ABHostIsAd(node)) {
        if (res) *res = NULL;
        return EAI_NONAME;
    }
    if (!ABOrig_getaddrinfo) ABResolveDNSOriginals();
    if (!ABOrig_getaddrinfo) return EAI_AGAIN;
    AB_dns_depth++;
    int r = ABOrig_getaddrinfo(node, service, hints, res);
    AB_dns_depth--;
    return r;
}

static struct hostent *AB_gethostbyname(const char *name) {
    if (AB_dns_depth == 0 && name && ABHostIsAd(name)) return NULL;
    if (!ABOrig_gethostbyname) ABResolveDNSOriginals();
    if (!ABOrig_gethostbyname) return NULL;
    AB_dns_depth++;
    struct hostent *r = ABOrig_gethostbyname(name);
    AB_dns_depth--;
    return r;
}

#pragma mark - Flutter channel hook

typedef void (^ABFlutterResult)(id _Nullable);
typedef void (^ABMethodHandler)(id call, ABFlutterResult result);

static void (*ABOrig_setMethodCallHandler)(id, SEL, id) = NULL;

static NSString *ABStringProperty(id obj, NSString *key) {
    if (!obj) return nil;
    id v = nil;
    @try { v = [obj valueForKey:key]; } @catch (__unused NSException *e) {}
    if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) return (NSString *)v;
    return nil;
}

static void ABHooked_setMethodCallHandler(id self, SEL _cmd, id handler) {
    NSString *channel = ABStringProperty(self, @"name");

    if (ABIsAdChannel(channel)) {
        ABMethodHandler fake = ^(id call, ABFlutterResult result) {
            NSString *method = ABStringProperty(call, @"method");
            NSLog(@"[AdBlock] blocked method=%@ on ad channel=%@", method ?: @"?", channel);
            if (result) result(nil);
        };
        if (ABOrig_setMethodCallHandler) ABOrig_setMethodCallHandler(self, _cmd, [fake copy]);
        return;
    }

    if (handler && ABOrig_setMethodCallHandler) {
        ABMethodHandler orig = (ABMethodHandler)[handler copy];
        NSString *ch = channel ? [channel copy] : @"";
        ABMethodHandler wrapper = ^(id call, ABFlutterResult result) {
            NSString *method = ABStringProperty(call, @"method");
            if (ABIsAdMethod(method)) {
                NSLog(@"[AdBlock] blocked ad method=%@ on channel=%@", method, ch);
                if (result) result(nil);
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

#pragma mark - QLSafeCheck bypass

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

#pragma mark - constructor

__attribute__((constructor)) static void ABInit(void) {
    @try { ABInstallSafeCheckHook(); } @catch (__unused NSException *e) {}
    @try { ABInstallFlutterHook(); } @catch (__unused NSException *e) {}
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        @try {
            ABInstallFlutterHook();
            ABInstallSafeCheckHook();
        } @catch (__unused NSException *e) {}
    });
    NSLog(@"[AdBlock] dylib v5 loaded");
}
