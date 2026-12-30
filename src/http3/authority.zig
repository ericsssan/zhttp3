// The host and port of an http(s) or CONNECT request: RFC 3986 §3.2.2–3.2.3.

const std = @import("std");

/// Characters no authority can contain, whatever the scheme.
pub const invalid_chars = "/?# \t\\";

pub const Authority = struct {
    /// Not empty. An IP literal keeps its brackets.
    host: []const u8,
    /// Null if there is no port or it is empty, which mean the same
    /// (RFC 9110 §§4.2.1–4.2.2).
    port: ?u16,
};

/// Parse `host [ ":" port ]`, or return null if `value` is not of that form.
/// userinfo is not accepted. `host` is a slice of `value`.
///
/// A registered name is only checked for characters that delimit other parts
/// of a URI.
pub fn parse(value: []const u8) ?Authority {
    var host_len: usize = undefined;
    if (std.mem.startsWith(u8, value, "[")) {
        const close = std.mem.indexOfScalar(u8, value, ']') orelse return null;
        const address = value[1..close];
        if (!isIpv6(address) and !isIpvFuture(address)) return null;
        host_len = close + 1;
    } else {
        // A name has no colon, so an IPv6 address without brackets fails here
        // or as a port.
        host_len = std.mem.indexOfScalar(u8, value, ':') orelse value.len;
        if (host_len == 0) return null;
        if (std.mem.indexOfAny(u8, value[0..host_len], invalid_chars ++ "@[]") != null) return null;
    }

    const host = value[0..host_len];
    const rest = value[host_len..];
    if (rest.len == 0) return .{ .host = host, .port = null };
    if (rest[0] != ':') return null;
    const digits = rest[1..];
    if (digits.len == 0) return .{ .host = host, .port = null };
    return .{ .host = host, .port = parseDecimal(digits, 65535) orelse return null };
}

/// Decimal digits with a value of at most `max`. Leading zeros are allowed, as
/// the grammar of a port is `*DIGIT`.
fn parseDecimal(digits: []const u8, max: u16) ?u16 {
    var value: u32 = 0;
    for (digits) |c| {
        if (!std.ascii.isDigit(c)) return null;
        value = value * 10 + (c - '0');
        if (value > max) return null;
    }
    return @intCast(value);
}

/// `IPv6address`, which has no zone identifier.
fn isIpv6(text: []const u8) bool {
    var rest = text;
    var pieces: usize = 0; // of 16 bits
    var elided = false;
    if (std.mem.startsWith(u8, rest, "::")) {
        elided = true;
        rest = rest[2..];
        if (rest.len == 0) return true;
    }
    while (std.mem.indexOfScalar(u8, rest, ':')) |colon| {
        if (!isH16(rest[0..colon])) return false;
        pieces += 1;
        rest = rest[colon + 1 ..];
        if (std.mem.startsWith(u8, rest, ":")) {
            if (elided) return false;
            elided = true;
            rest = rest[1..];
            if (rest.len == 0) return pieces <= 7;
        }
    }
    if (isIpv4(rest)) {
        pieces += 2;
    } else if (isH16(rest)) {
        pieces += 1;
    } else return false;
    return if (elided) pieces <= 7 else pieces == 8;
}

fn isH16(text: []const u8) bool {
    return text.len <= 4 and isHex(text);
}

fn isHex(text: []const u8) bool {
    for (text) |c| {
        if (!std.ascii.isHex(c)) return false;
    }
    return text.len > 0;
}

fn isIpv4(text: []const u8) bool {
    var octets: usize = 0;
    var it = std.mem.splitScalar(u8, text, '.');
    while (it.next()) |octet| {
        octets += 1;
        if (octets > 4 or octet.len == 0 or octet.len > 3) return false;
        if (octet.len > 1 and octet[0] == '0') return false;
        if (parseDecimal(octet, 255) == null) return false;
    }
    return octets == 4;
}

/// `"v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )`
fn isIpvFuture(text: []const u8) bool {
    if (text.len == 0 or std.ascii.toLower(text[0]) != 'v') return false;
    const dot = std.mem.indexOfScalar(u8, text, '.') orelse return false;
    if (!isHex(text[1..dot])) return false;
    const address = text[dot + 1 ..];
    for (address) |c| {
        if (!std.ascii.isAlphanumeric(c) and std.mem.indexOfScalar(u8, "-._~!$&'()*+,;=:", c) == null) return false;
    }
    return address.len > 0;
}

const testing = std.testing;

fn expectParsed(value: []const u8, host: []const u8, port: ?u16) !void {
    errdefer std.debug.print("authority: \"{s}\"\n", .{value});
    const a = parse(value) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings(host, a.host);
    try testing.expectEqual(port, a.port);
}

fn expectInvalid(values: []const []const u8) !void {
    for (values) |value| {
        errdefer std.debug.print("authority: \"{s}\"\n", .{value});
        try testing.expectEqual(null, parse(value));
    }
}

test "authority: host and port" {
    try expectParsed("example.com", "example.com", null);
    try expectParsed("example.com:443", "example.com", 443);
    try expectParsed("192.0.2.1:80", "192.0.2.1", 80);
    try expectParsed("[::1]", "[::1]", null);
    try expectParsed("[::1]:443", "[::1]", 443);
    // Anything that is not an IPv4 address is a registered name.
    try expectParsed("999.1.1", "999.1.1", null);
    try expectParsed("a_b.%C3%A9.:1", "a_b.%C3%A9.", 1);
    try expectInvalid(&.{ "", ":", ":443", "user@host", "user:1@host", "@", "a b", "a/b", "a?b", "a#b", "a\\b", "a\tb" });
}

test "authority: an empty port is no port" {
    try expectParsed("host:", "host", null);
    try expectParsed("[::1]:", "[::1]", null);
}

test "authority: port digits and range" {
    try expectParsed("host:0", "host", 0);
    try expectParsed("host:00443", "host", 443);
    try expectParsed("host:0000000065535", "host", 65535);
    try expectInvalid(&.{
        "host:65536",
        "host:99999",
        "host:100000",
        "host:4294967296",
        "host:18446744073709551617",
        "host:abc",
        "host:44a",
        "host:0x50",
        "host:+80",
        "host:-80",
        "host:8_0",
        "host:80 ",
        "host:80:80",
        "host::80",
        "host:80/",
        "host:\xd9\xa1",
    });
}

test "authority: IPv6 addresses" {
    for ([_][]const u8{
        "::",
        "::1",
        "1::",
        "1:2:3:4:5:6:7:8",
        "0001:0002:0003:0004:0005:0006:0007:0008",
        "2001:DB8::a:b",
        "1:2:3:4:5:6:7::",
        "::2:3:4:5:6:7:8",
        "1:2:3::5:6:7:8",
        "::192.0.2.1",
        "::ffff:192.0.2.1",
        "64:ff9b::255.255.255.0",
        "1:2:3:4:5:6:192.0.2.1",
        "1:2:3:4:5::192.0.2.1",
    }) |address| {
        var buf: [64]u8 = undefined;
        const host = try std.fmt.bufPrint(&buf, "[{s}]", .{address});
        try expectParsed(host, host, null);
    }
    try expectInvalid(&.{
        "[]",
        "[:]",
        "[:::]",
        "[1]",
        "[:1]",
        "[1:]",
        "[::1:]",
        "[1:::2]",
        "[1::2::3]",
        "[::1::]",
        "[1:2:3:4:5:6:7]",
        "[1:2:3:4:5:6:7:8:9]",
        "[1:2:3:4:5:6:7:]",
        "[1:2:3:4::5:6:7:8]",
        "[12345::]",
        "[::g]",
        "[192.0.2.1]",
        "[::192.0.2]",
        "[::192.0.2.1.1]",
        "[::192.0.2.256]",
        "[::192.0.2.01]",
        "[::192.0.2.]",
        "[::192.0.2.1:1]",
        "[1:2:3:4:5:6:7:192.0.2.1]",
        "[1:2:3:4:5:6::192.0.2.1]",
        "[host]",
        "[ ::1]",
    });
}

test "authority: IPv6 zone identifiers are not part of the grammar" {
    try expectInvalid(&.{ "[fe80::1%en0]", "[fe80::1%25en0]", "[fe80::1%25en0]:443", "[fe80::1%]" });
}

test "authority: IPvFuture" {
    try expectParsed("[v1.a]", "[v1.a]", null);
    try expectParsed("[VaF.-._~!$&'()*+,;=:]:443", "[VaF.-._~!$&'()*+,;=:]", 443);
    try expectInvalid(&.{ "[v]", "[v1]", "[v1.]", "[v.a]", "[vg.a]", "[1.a]", "[v1.a%20]", "[v1.a@b]", "[v1.[]", "[v1.a/b]" });
}

test "authority: brackets" {
    try expectInvalid(&.{
        "[",
        "]",
        "[::1",
        "[::1:443",
        "::1]",
        "[[::1]]",
        "[::1]]",
        "[::1]443",
        "[::1]host",
        "[::1] :443",
        "[::1].:443",
        "[::1]:abc",
        "[::1]:65536",
        "[::1]:443]",
        "host[::1]",
        "a[b",
        "a]b",
    });
}

test "authority: IPv6 without brackets" {
    try expectInvalid(&.{ "::", "::1", "2001:db8::1", "1:2:3:4:5:6:7:8", "fe80::1:443" });
}
