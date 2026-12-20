#import <Foundation/Foundation.h>
#import <netdb.h>
#import <arpa/inet.h>
#import <string.h>

typedef void (^TestResult)(id _Nullable);
typedef void (^TestHandler)(id call, TestResult result);

@interface FakeCall : NSObject
@property (nonatomic, copy) NSString *method;
@end
@implementation FakeCall
@end

@interface FlutterMethodChannel : NSObject
@property (nonatomic, copy, readonly) NSString *name;
@property (nonatomic, copy) TestHandler handler;
- (instancetype)initWithName:(NSString *)name;
- (void)setMethodCallHandler:(TestHandler)handler;
- (id)invoke:(NSString *)method;
@end
@implementation FlutterMethodChannel {
    NSString *_name;
}
- (NSString *)name { return _name; }
- (instancetype)initWithName:(NSString *)name {
    if ((self = [super init])) { _name = [name copy]; }
    return self;
}
- (void)setMethodCallHandler:(TestHandler)handler {
    self.handler = handler;
}
- (id)invoke:(NSString *)method {
    FakeCall *c = [FakeCall new];
    c.method = method;
    __block id got = nil;
    __block BOOL done = NO;
    if (!self.handler) { NSLog(@"NO HANDLER %@", method); return nil; }
    self.handler(c, ^(id r) { got = r; done = YES; });
    NSLog(@"invoke %@ -> done=%d result=%@", method, done, got);
    return done ? got : nil;
}
@end

@interface QLSafeCheck : NSObject
+ (BOOL)isSafeSystem;
+ (BOOL)checkCodeSignWithProvisionID:(id)pid;
+ (BOOL)isJailbroken;
+ (BOOL)isJailbroken1;
+ (BOOL)isJailbroken2;
+ (BOOL)isJailbroken3;
+ (BOOL)isInjectDylib;
+ (BOOL)checkDebugger;
+ (BOOL)checkMach_O;
@end
@implementation QLSafeCheck
+ (BOOL)isSafeSystem { return NO; }
+ (BOOL)checkCodeSignWithProvisionID:(id)pid { return NO; }
+ (BOOL)isJailbroken { return YES; }
+ (BOOL)isJailbroken1 { return YES; }
+ (BOOL)isJailbroken2 { return YES; }
+ (BOOL)isJailbroken3 { return YES; }
+ (BOOL)isInjectDylib { return YES; }
+ (BOOL)checkDebugger { return YES; }
+ (BOOL)checkMach_O { return YES; }
@end

static int fails = 0;
static void CHECK(BOOL cond, const char *name) {
    printf("%s %s\n", cond ? "PASS" : "FAIL", name);
    fflush(stdout);
    if (!cond) fails++;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        CHECK([QLSafeCheck isSafeSystem] == YES, "QLSafeCheck isSafeSystem -> YES");
        CHECK([QLSafeCheck checkCodeSignWithProvisionID:@"x"] == YES, "QLSafeCheck checkCodeSign -> YES");
        CHECK([QLSafeCheck isJailbroken] == NO, "QLSafeCheck isJailbroken -> NO");
        CHECK([QLSafeCheck isJailbroken1] == NO, "QLSafeCheck isJailbroken1 -> NO");
        CHECK([QLSafeCheck isJailbroken2] == NO, "QLSafeCheck isJailbroken2 -> NO");
        CHECK([QLSafeCheck isJailbroken3] == NO, "QLSafeCheck isJailbroken3 -> NO");
        CHECK([QLSafeCheck isInjectDylib] == NO, "QLSafeCheck isInjectDylib -> NO");
        CHECK([QLSafeCheck checkDebugger] == NO, "QLSafeCheck checkDebugger -> NO");
        CHECK([QLSafeCheck checkMach_O] == NO, "QLSafeCheck checkMach_O -> NO");

        FlutterMethodChannel *ad = [[FlutterMethodChannel alloc] initWithName:@"qinlin_union_ad"];
        __block BOOL adHandlerCalled = NO;
        [ad setMethodCallHandler:^(id call, TestResult result) {
            adHandlerCalled = YES;
            if (result) result(@"REAL");
        }];
        id r1 = [ad invoke:@"loadSplash"];
        CHECK(!adHandlerCalled && r1 == nil, "ad channel fake handler blocks loadSplash");
        id r2 = [ad invoke:@"someOtherAdMethod"];
        CHECK(!adHandlerCalled && r2 == nil, "ad channel blanket blocked");

        FlutterMethodChannel *biz = [[FlutterMethodChannel alloc] initWithName:@"qinlin_method_channel"];
        __block BOOL bizCalled = NO;
        [biz setMethodCallHandler:^(id call, TestResult result) {
            bizCalled = YES;
            if (result) result(@"OK");
        }];
        id r3 = [biz invoke:@"getIosPackageInfo"];
        CHECK(bizCalled && [r3 isEqual:@"OK"], "business channel passthrough");
        bizCalled = NO;
        id r4 = [biz invoke:@"q_splash_show"];
        CHECK(!bizCalled && r4 == nil, "business channel ad method q_splash_show blocked");
        bizCalled = NO;
        id r5 = [biz invoke:@"showReward"];
        CHECK(!bizCalled && r5 == nil, "business channel ad method showReward blocked");

        struct addrinfo hints;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        struct addrinfo *res = NULL;
        int e1 = getaddrinfo("localhost", "80", &hints, &res);
        CHECK(e1 == 0 && res != NULL, "getaddrinfo localhost works");
        if (res) freeaddrinfo(res);
        res = NULL;
        int e2 = getaddrinfo("qadx.qinlinad.com", "80", &hints, &res);
        CHECK(e2 != 0, "getaddrinfo ad domain blocked");
        if (res) freeaddrinfo(res);
        struct hostent *h1 = gethostbyname("localhost");
        CHECK(h1 != NULL, "gethostbyname localhost works");
        struct hostent *h2 = gethostbyname("qadx.qinlinad.com");
        CHECK(h2 == NULL, "gethostbyname ad domain blocked");

        printf("FAILS=%d\n", fails);
        fflush(stdout);
        return fails ? 1 : 0;
    }
}
