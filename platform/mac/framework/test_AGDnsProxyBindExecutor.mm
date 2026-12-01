#import <AGDnsProxy/AGDnsProxy.h>
#import <Foundation/Foundation.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

/// An executor that records the request and returns a bound loopback socket.
@interface TestBindExecutor : NSObject <AGDnsBindExecutor>

@property(nonatomic) NSInteger calls;
@property(nonatomic, copy) NSString *lastAddress;
@property(nonatomic) NSInteger lastPort;
@property(nonatomic) AGDnsListenerProtocol lastProto;
/// If not zero, the executor returns an error with this code instead of a socket.
@property(nonatomic) NSInteger failCode;

@end

@implementation TestBindExecutor

- (int)bindAddress:(NSString *)address port:(NSInteger)port proto:(AGDnsListenerProtocol)proto error:(NSError **)error {
    self.calls += 1;
    self.lastAddress = address;
    self.lastPort = port;
    self.lastProto = proto;

    if (self.failCode != 0) {
        if (error) {
            *error = [NSError errorWithDomain:AGDnsProxyErrorDomain
                                         code:self.failCode
                                     userInfo:@{NSLocalizedDescriptionKey: @"Test executor failure"}];
        }
        return -1;
    }

    int type = (proto == AGLP_TCP) ? SOCK_STREAM : SOCK_DGRAM;
    int fd = socket(AF_INET, type, 0);
    if (fd < 0) {
        return -1;
    }

    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (const struct sockaddr *) &addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags != -1) {
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }

    return fd;
}

@end

static AGDnsListenerSettings *makeListener(NSInteger port, AGDnsListenerProtocol proto) {
    auto *listener = [[AGDnsListenerSettings alloc] init];
    listener.address = @"127.0.0.1";
    listener.port = port;
    listener.proto = proto;
    listener.persistent = NO;
    listener.idleTimeoutMs = 10;
    return listener;
}

static AGDnsProxyConfig *makeConfig(NSArray<AGDnsListenerSettings *> *listeners, NSString *helperPath) {
    auto *upstream = [[AGDnsUpstream alloc] init];
    upstream.address = @"94.140.14.14";
    upstream.bootstrap = nil;
    upstream.serverIps = nil;
    upstream.id = 42;
    upstream.outboundInterfaceName = nil;

    auto *config = [AGDnsProxyConfig getDefault];
    config.upstreams = @[upstream];
    config.listeners = listeners;
    config.helperPath = helperPath;
    config.upstreamTimeoutMs = 1000;
    return config;
}

/// The proxy gets listener descriptors from the executor for privileged ports.
static int testExecutorIsUsedForPrivilegedPort() {
    auto *udp = makeListener(53, AGLP_UDP);
    auto *tcp = makeListener(53, AGLP_TCP);
    auto *executor = [[TestBindExecutor alloc] init];
    auto *config = makeConfig(@[udp, tcp], @"/nonexistent/adguard-tun-helper");
    config.bindExecutor = executor;

    NSError *error = nil;
    auto *proxy = [[AGDnsProxy alloc] initWithConfig:config handler:[AGDnsProxyEvents new] error:&error];
    if (proxy == nil) {
        NSLog(@"Failed to initialize the proxy: %@", error);
        return 1;
    }

    int result = 0;
    if (executor.calls != 2) {
        NSLog(@"The executor was called %ld times, expected 2", (long) executor.calls);
        result = 2;
    } else if (![executor.lastAddress isEqualToString:@"127.0.0.1"] || executor.lastPort != 53) {
        NSLog(@"The executor got an unexpected address or port: %@:%ld", executor.lastAddress, (long) executor.lastPort);
        result = 3;
    } else if (executor.lastProto != AGLP_TCP) {
        NSLog(@"The executor got an unexpected protocol: %ld", (long) executor.lastProto);
        result = 4;
    }

    [proxy stop];
    return result;
}

/// An executor error stops the initialization.
static int testExecutorErrorIsPropagated() {
    auto *executor = [[TestBindExecutor alloc] init];
    executor.failCode = AGDPE_PROXY_INIT_HELPER_BIND_ERROR;
    auto *config = makeConfig(@[makeListener(53, AGLP_UDP)], nil);
    config.bindExecutor = executor;

    NSError *error = nil;
    auto *proxy = [[AGDnsProxy alloc] initWithConfig:config handler:[AGDnsProxyEvents new] error:&error];
    [proxy stop];

    if (proxy != nil) {
        NSLog(@"The proxy was initialized with a failing executor");
        return 5;
    }
    if (error == nil || error.code != AGDPE_PROXY_INIT_HELPER_BIND_ERROR) {
        NSLog(@"The executor error was not propagated: %@", error);
        return 6;
    }
    if (executor.calls != 1) {
        NSLog(@"The executor was called %ld times, expected 1", (long) executor.calls);
        return 7;
    }

    return 0;
}

/// The executor is not used for unprivileged ports.
static int testExecutorIsNotUsedForUnprivilegedPort() {
    auto *executor = [[TestBindExecutor alloc] init];
    auto *config = makeConfig(@[makeListener(0, AGLP_UDP)], @"/nonexistent/adguard-tun-helper");
    config.bindExecutor = executor;

    NSError *error = nil;
    auto *proxy = [[AGDnsProxy alloc] initWithConfig:config handler:[AGDnsProxyEvents new] error:&error];
    if (proxy == nil) {
        NSLog(@"Failed to initialize the proxy: %@", error);
        return 8;
    }

    int result = 0;
    if (executor.calls != 0) {
        NSLog(@"The executor was called for an unprivileged port");
        result = 9;
    }

    [proxy stop];
    return result;
}

/// Without an executor, the proxy still runs the helper from `helperPath`.
static int testHelperPathIsTheDefault() {
    auto *config = makeConfig(@[makeListener(53, AGLP_UDP)], @"/nonexistent/adguard-tun-helper");

    NSError *error = nil;
    auto *proxy = [[AGDnsProxy alloc] initWithConfig:config handler:[AGDnsProxyEvents new] error:&error];
    [proxy stop];

    if (proxy != nil) {
        NSLog(@"The proxy was initialized without the helper");
        return 10;
    }
    if (error == nil || error.code != AGDPE_PROXY_INIT_ERROR) {
        NSLog(@"The helper launch error was not reported: %@", error);
        return 11;
    }

    return 0;
}

int main() {
    int result = testExecutorIsUsedForPrivilegedPort();
    if (result != 0) {
        return result;
    }

    result = testExecutorErrorIsPropagated();
    if (result != 0) {
        return result;
    }

    result = testExecutorIsNotUsedForUnprivilegedPort();
    if (result != 0) {
        return result;
    }

    return testHelperPathIsTheDefault();
}
