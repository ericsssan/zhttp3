// HTTP-semantic types — protocol-agnostic.
//
// Handlers never see frame types, stream IDs, or QPACK state.
// The HTTP/3 adapter layer translates between wire protocol and these types.

pub const MAX_HEADERS = 64;

pub const HeaderField = struct {
    name: []const u8,
    value: []const u8,
};

pub const Headers = struct {
    fields: [MAX_HEADERS]HeaderField = undefined,
    len: usize = 0,

    /// Append a header field. Returns error.TooManyHeaders, leaving the list
    /// unchanged, if it already holds MAX_HEADERS fields.
    pub fn add(self: *Headers, name: []const u8, value: []const u8) error{TooManyHeaders}!void {
        if (self.len >= MAX_HEADERS) return error.TooManyHeaders;
        self.fields[self.len] = .{ .name = name, .value = value };
        self.len += 1;
    }

    /// Returns the first value with an exact name match, or null.
    /// Like `items`, this requires `len` to be at most MAX_HEADERS.
    pub fn get(self: *const Headers, name: []const u8) ?[]const u8 {
        for (self.items()) |f| {
            if (std.mem.eql(u8, f.name, name)) return f.value;
        }
        return null;
    }

    /// The fields added so far. `len` must not exceed MAX_HEADERS; code that
    /// takes a Headers from a handler should check it before calling this.
    pub fn items(self: *const Headers) []const HeaderField {
        std.debug.assert(self.len <= MAX_HEADERS);
        return self.fields[0..self.len];
    }
};

const priority_field = @import("priority.zig");
pub const Priority = priority_field.Priority;

pub const Request = struct {
    method: []const u8,
    path: []const u8,
    query: []const u8,
    headers: Headers,
    body: []const u8,
    /// The target URI scheme. Absent for ordinary CONNECT.
    scheme: ?[]const u8 = null,
    /// The request authority, taken from Host for HTTP(S) when :authority is absent.
    authority: ?[]const u8 = null,

    /// The response priority requested by the client (RFC 9218).
    /// A malformed dictionary uses both defaults. Missing or unsupported
    /// members use the default for that member.
    pub fn priority(self: *const Request) Priority {
        var result: Priority = .{};
        var first_line = true;
        for (self.headers.items()) |field| {
            if (!std.ascii.eqlIgnoreCase(field.name, "priority")) continue;
            // Field lines can be parsed in order at dictionary member boundaries.
            const line = if (first_line) field.value else std.mem.trimStart(u8, field.value, " \t");
            priority_field.parseLine(line, &result) catch return .{};
            first_line = false;
        }
        return result;
    }
};

/// A server push promise: a resource the server will proactively push.
/// Handlers add push promises to Response before (or alongside) the response.
/// The HTTP/3 adapter layer translates these into PUSH_PROMISE frames and
/// push streams on the wire.
/// `method` is GET or HEAD, and `headers` starts with `:scheme` and
/// `:authority`; otherwise the HTTP/3 layer does not send the promise.
pub const PushPromise = struct {
    method: []const u8,
    path: []const u8,
    headers: Headers,
};

pub const MAX_PUSH_PROMISES = 4;

pub const Response = struct {
    status: u16 = 200,
    headers: Headers = .{},
    body: []const u8 = "",
    push_promises: [MAX_PUSH_PROMISES]PushPromise = undefined,
    push_count: usize = 0,

    /// Enqueue a server push promise. Returns a pointer to the new slot so
    /// the handler can add headers to it, or error.TooManyPushes if
    /// MAX_PUSH_PROMISES are already queued.
    pub fn addPush(self: *Response, method: []const u8, path: []const u8) error{TooManyPushes}!*PushPromise {
        if (self.push_count >= MAX_PUSH_PROMISES) return error.TooManyPushes;
        const p = &self.push_promises[self.push_count];
        self.push_count += 1;
        p.* = .{ .method = method, .path = path, .headers = .{} };
        return p;
    }

    /// Return a slice over the enqueued push promises. `push_count` must not
    /// exceed MAX_PUSH_PROMISES.
    pub fn pushes(self: *const Response) []const PushPromise {
        std.debug.assert(self.push_count <= MAX_PUSH_PROMISES);
        return self.push_promises[0..self.push_count];
    }
};

/// Protocol-agnostic request handler.
/// Operates on pre-allocated buffers — no allocator in the signature.
pub const Handler = *const fn (req: *const Request, res: *Response) void;

/// Middleware function: calls next() to continue the chain.
pub const MiddlewareFn = *const fn (req: *const Request, res: *Response, next: Handler) void;

const std = @import("std");

// ----------------------------------------------------------------------------
// Tests
// ----------------------------------------------------------------------------

test "Headers: add and get" {
    const std_ = @import("std");
    var h: Headers = .{};
    try std_.testing.expectEqual(@as(?[]const u8, null), h.get("content-type"));
    try h.add("content-type", "application/json");
    try h.add("x-request-id", "abc-123");
    try h.add("x-request-id", "def-456");

    try std_.testing.expectEqualStrings("application/json", h.get("content-type").?);
    try std_.testing.expectEqualStrings("abc-123", h.get("x-request-id").?);
    try std_.testing.expectEqual(@as(?[]const u8, null), h.get("authorization"));
}

test "Headers: items slice" {
    const std_ = @import("std");
    var h: Headers = .{};
    try h.add("a", "1");
    try h.add("b", "2");

    const s = h.items();
    try std_.testing.expectEqual(@as(usize, 2), s.len);
    try std_.testing.expectEqualStrings("a", s[0].name);
    try std_.testing.expectEqualStrings("2", s[1].value);
}

test "Response: default values" {
    const std_ = @import("std");
    const res: Response = .{};
    try std_.testing.expectEqual(@as(u16, 200), res.status);
    try std_.testing.expectEqualStrings("", res.body);
    try std_.testing.expectEqual(@as(usize, 0), res.headers.len);
    try std_.testing.expectEqual(@as(usize, 0), res.push_count);
}

test "Response.addPush: enqueues a push promise" {
    const std_ = @import("std");
    var res: Response = .{};
    _ = try res.addPush("GET", "/style.css");
    try std_.testing.expectEqual(@as(usize, 1), res.push_count);
    try std_.testing.expectEqualStrings("GET", res.pushes()[0].method);
    try std_.testing.expectEqualStrings("/style.css", res.pushes()[0].path);
}

test "Response.addPush: returned pointer allows header mutation" {
    const std_ = @import("std");
    var res: Response = .{};
    const p = try res.addPush("GET", "/app.js");
    try p.headers.add("cache-control", "max-age=3600");
    try std_.testing.expectEqualStrings("max-age=3600", res.pushes()[0].headers.get("cache-control").?);
}

test "Response.addPush: multiple pushes" {
    const std_ = @import("std");
    var res: Response = .{};
    _ = try res.addPush("GET", "/a.css");
    _ = try res.addPush("GET", "/b.js");
    _ = try res.addPush("GET", "/c.woff2");
    try std_.testing.expectEqual(@as(usize, 3), res.push_count);
    try std_.testing.expectEqualStrings("/b.js", res.pushes()[1].path);
}

// ---- Regression tests: fixed-capacity overflow (#4) ------------------------

test "Headers.add: 65th header returns TooManyHeaders (#4)" {
    const std_ = @import("std");
    var h: Headers = .{};
    for (0..MAX_HEADERS - 1) |_| try h.add("x", "y");
    try h.add("content-type", "text/plain");
    try std_.testing.expectError(error.TooManyHeaders, h.add("one-too-many", "z"));
    try std_.testing.expectEqual(@as(usize, MAX_HEADERS), h.len);
    try std_.testing.expectEqualStrings("text/plain", h.get("content-type").?);
    try std_.testing.expectEqual(@as(?[]const u8, null), h.get("one-too-many"));
}

test "Response: 65 response headers returns TooManyHeaders (#4)" {
    const std_ = @import("std");
    var res: Response = .{};
    for (0..MAX_HEADERS) |_| try res.headers.add("x", "y");
    try std_.testing.expectError(error.TooManyHeaders, res.headers.add("one-too-many", "z"));
    try std_.testing.expectEqual(@as(usize, MAX_HEADERS), res.headers.items().len);
}

test "PushPromise: 65 push promise headers returns TooManyHeaders (#4)" {
    const std_ = @import("std");
    var res: Response = .{};
    const p = try res.addPush("GET", "/a.css");
    for (0..MAX_HEADERS) |_| try p.headers.add("x", "y");
    try std_.testing.expectError(error.TooManyHeaders, p.headers.add("one-too-many", "z"));
    try std_.testing.expectEqual(@as(usize, MAX_HEADERS), res.pushes()[0].headers.len);
}

test "Response.addPush: push beyond MAX_PUSH_PROMISES returns TooManyPushes (#4)" {
    const std_ = @import("std");
    var res: Response = .{};
    for (0..MAX_PUSH_PROMISES) |_| _ = try res.addPush("GET", "/x");
    try std_.testing.expectError(error.TooManyPushes, res.addPush("GET", "/one-too-many"));
    try std_.testing.expectEqual(@as(usize, MAX_PUSH_PROMISES), res.pushes().len);
}

test "Request.priority: structured dictionary members" {
    const Case = struct { value: []const u8, expected: Priority = .{} };
    const cases = [_]Case{
        .{ .value = "u=0, i", .expected = .{ .urgency = 0, .incremental = true } },
        .{ .value = " u=7; x=token,\ti=?1 ", .expected = .{ .urgency = 7, .incremental = true } },
        .{ .value = "i=?0, u=-0", .expected = .{ .urgency = 0 } },
        .{ .value = "u=8, i", .expected = .{ .incremental = true } },
        .{ .value = "u=2, i=1", .expected = .{ .urgency = 2 } },
        .{ .value = "u=2, i, u=1.0, i=(?1)" },
        .{ .value = "u=5, u=1, i=?0, i", .expected = .{ .urgency = 1, .incremental = true } },
        .{ .value = "x=(\"a,b\";p :YQ: ?0 -1.25 Te/st:foo);flag, u=4", .expected = .{ .urgency = 4 } },
        .{ .value = "x, u=?1, i=maybe" },
        .{ .value = "" },
        .{ .value = "u=1, i=?2" },
        .{ .value = "u=1," },
        .{ .value = "u=1, x=\"bad\\escape\"" },
        .{ .value = "u=1, x=:a===:" },
        .{ .value = "u=1, x=(a,b)" },
        .{ .value = "u=1, x=1234567890123456" },
    };
    // The accessor works on the same Request literals as before.
    var req: Request = .{ .method = "GET", .path = "/", .query = "", .headers = .{}, .body = "" };
    try std.testing.expectEqual(Priority{}, req.priority());
    for (cases) |case| {
        req.headers = .{};
        try req.headers.add("Priority", case.value);
        try std.testing.expectEqual(case.expected, req.priority());
    }
}
