//! egress: the full rung's outbound path. Every full-rung instance has its
//! own net namespace (loopback only); with `security.network = "allow"` the
//! daemon runs an HTTP CONNECT proxy for it (plain http:// is refused), listening on
//! 127.0.0.1:3128 inside that namespace and connecting out from the host
//! after the destination policy (policy.zig). The instance gets
//! HTTPS_PROXY/HTTP_PROXY (and lowercase) plus NO_PROXY in its env.
const std = @import("std");
pub const policy = @import("policy.zig");
pub const http = @import("http.zig");
pub const proxy = @import("proxy.zig");
pub const dns = @import("dns.zig");
pub const ifaddr = @import("ifaddr.zig");
pub const gateway = @import("gateway.zig");
pub const secrets = @import("secrets.zig");
pub const relay = @import("relay.zig");
pub const preview_auth = @import("preview_auth.zig");
pub const Proxy = proxy.Proxy;
pub const default_port = proxy.default_port;

/// Env entries every process of a proxied instance gets.
pub const proxy_env = [_][]const u8{
    "HTTPS_PROXY=http://127.0.0.1:3128",
    "HTTP_PROXY=http://127.0.0.1:3128",
    "https_proxy=http://127.0.0.1:3128",
    "http_proxy=http://127.0.0.1:3128",
    "NO_PROXY=localhost,127.0.0.1,::1",
    "no_proxy=localhost,127.0.0.1,::1",
};

test {
    std.testing.refAllDecls(@This());
}
