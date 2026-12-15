// HTTP/3 graceful shutdown — RFC 9114 §5.2
//
// The GOAWAY identifier a server sends is the first client-initiated
// bidirectional stream ID it will NOT process: requests on streams with that
// ID or greater are rejected, requests below it may still arrive (reordering)
// and are served.
//
// Shutdown sequence (server side):
//
//   1. initiateShutdown(goaway_id, buf) writes a GOAWAY frame into buf and
//      moves running → draining. It may be called again with a smaller or
//      equal ID; §5.2 recommends sending 2^62-4 (`max_goaway_id`) first and
//      the real ID once in-flight requests have been accounted for.
//
//   2. requestStarted(stream_id) accepts streams below the GOAWAY ID and
//      returns error.RequestRejected for the rest (the caller resets those
//      with H3_REQUEST_REJECTED). requestFinished() decrements the counter.
//
//   3. finishShutdown() says no further GOAWAY will be sent. Once that has
//      been called and no requests are in flight, the state becomes closed
//      and the connection may be torn down.

const std = @import("std");
const frame = @import("frame.zig");

/// Largest client-initiated bidirectional stream ID: 2^62-4.
pub const max_goaway_id: u64 = (1 << 62) - 4;

pub const Error = error{
    /// Output buffer too small for the GOAWAY frame.
    BufferTooSmall,
    /// The GOAWAY ID is not a client-initiated bidirectional stream ID
    /// (a multiple of 4 no larger than 2^62-4).
    InvalidId,
    /// initiateShutdown called with a larger ID than a previous call.
    /// RFC 9114 §5.2 forbids increasing GOAWAY IDs.
    GoawayIdIncreased,
    /// The request's stream ID is at or above the GOAWAY ID; reject it with
    /// H3_REQUEST_REJECTED.
    RequestRejected,
    /// requestStarted was given a stream ID that is not client-initiated
    /// bidirectional (not a multiple of 4).
    InvalidStreamId,
    /// Operation not valid in the current shutdown state.
    InvalidState,
};

pub const ShutdownState = enum { running, draining, closed };

pub const Shutdown = struct {
    state: ShutdownState = .running,
    /// ID carried by the most recently sent GOAWAY. null = none sent.
    goaway_id: ?u64 = null,
    /// Count of requests currently being processed.
    in_flight: usize = 0,
    /// Set by finishShutdown(): no further GOAWAY will be sent.
    finishing: bool = false,

    /// Write a GOAWAY frame carrying `goaway_id` into buf and enter draining.
    ///
    /// `goaway_id` is the first client-initiated bidirectional stream ID that
    /// will not be processed. It must be a multiple of 4, at most
    /// `max_goaway_id`, and no larger than any previously sent ID. State only
    /// changes once the frame has been written.
    pub fn initiateShutdown(self: *Shutdown, goaway_id: u64, buf: []u8) Error!usize {
        if (self.state == .closed or self.finishing) return error.InvalidState;
        if (goaway_id % 4 != 0 or goaway_id > max_goaway_id) return error.InvalidId;
        if (self.goaway_id) |prev| {
            if (goaway_id > prev) return error.GoawayIdIncreased;
        }
        const n = frame.writeGoaway(buf, goaway_id) catch return error.BufferTooSmall;
        self.state = .draining;
        self.goaway_id = goaway_id;
        return n;
    }

    /// Signal that no further GOAWAY will be sent. The state becomes closed
    /// once no requests are in flight.
    pub fn finishShutdown(self: *Shutdown) Error!void {
        if (self.state != .draining) return error.InvalidState;
        self.finishing = true;
        self.maybeClose();
    }

    /// Record that a request on `stream_id` has started. Valid while
    /// draining for streams below the GOAWAY ID.
    /// Returns error.InvalidStreamId if `stream_id` is not a client-initiated
    /// bidirectional stream, and error.RequestRejected if a GOAWAY with an ID
    /// at or below `stream_id` has been sent (also after close).
    pub fn requestStarted(self: *Shutdown, stream_id: u64) Error!void {
        if (stream_id % 4 != 0) return error.InvalidStreamId;
        if (self.goaway_id) |id| {
            if (stream_id >= id) return error.RequestRejected;
        }
        if (self.state == .closed) return error.InvalidState;
        self.in_flight += 1;
    }

    /// Record that a request has finished.
    pub fn requestFinished(self: *Shutdown) void {
        if (self.in_flight > 0) self.in_flight -= 1;
        self.maybeClose();
    }

    pub fn isDraining(self: *const Shutdown) bool {
        return self.state == .draining;
    }

    pub fn isClosed(self: *const Shutdown) bool {
        return self.state == .closed;
    }

    fn maybeClose(self: *Shutdown) void {
        if (self.state == .draining and self.finishing and self.in_flight == 0) {
            self.state = .closed;
        }
    }
};

// ----------------------------------------------------------------------------
// Tests
// ----------------------------------------------------------------------------

const testing = std.testing;

fn sentId(buf: []const u8) !u64 {
    const hdr = try frame.parseHeader(buf);
    try testing.expectEqual(frame.FrameType.goaway, hdr.frame_type);
    const start = hdr.header_len;
    return frame.parseGoaway(buf[start .. start + @as(usize, @intCast(hdr.payload_len))]);
}

test "Shutdown: initial state is running" {
    const s: Shutdown = .{};
    try testing.expectEqual(ShutdownState.running, s.state);
    try testing.expect(!s.isDraining());
    try testing.expect(!s.isClosed());
}

test "Shutdown.initiateShutdown: writes GOAWAY and enters draining" {
    var s: Shutdown = .{};
    var buf: [16]u8 = undefined;
    const n = try s.initiateShutdown(100, &buf);
    try testing.expectEqual(@as(u64, 100), try sentId(buf[0..n]));
    try testing.expect(s.isDraining());
}

test "Shutdown: stays draining with no in-flight requests until finishShutdown" {
    var s: Shutdown = .{};
    var buf: [16]u8 = undefined;
    _ = try s.initiateShutdown(0, &buf);
    try testing.expect(s.isDraining());
    try s.finishShutdown();
    try testing.expect(s.isClosed());
}

test "Shutdown: two-step GOAWAY (2^62-4 then real ID) with no requests in flight" {
    var s: Shutdown = .{};
    var buf: [16]u8 = undefined;
    const n1 = try s.initiateShutdown(max_goaway_id, &buf);
    try testing.expectEqual(max_goaway_id, try sentId(buf[0..n1]));
    const n2 = try s.initiateShutdown(8, &buf);
    try testing.expectEqual(@as(u64, 8), try sentId(buf[0..n2]));
    try testing.expectEqual(@as(?u64, 8), s.goaway_id);
    // Equal ID is allowed too.
    _ = try s.initiateShutdown(8, &buf);
}

test "Shutdown.initiateShutdown: increasing ID is rejected" {
    var s: Shutdown = .{};
    var buf: [16]u8 = undefined;
    _ = try s.initiateShutdown(40, &buf);
    try testing.expectError(error.GoawayIdIncreased, s.initiateShutdown(44, &buf));
    try testing.expectEqual(@as(?u64, 40), s.goaway_id);
}

test "Shutdown.initiateShutdown: ID must be a client bidi stream ID" {
    var s: Shutdown = .{};
    var buf: [16]u8 = undefined;
    for ([_]u64{ 1, 2, 3, 5, max_goaway_id + 4, std.math.maxInt(u64) }) |id| {
        try testing.expectError(error.InvalidId, s.initiateShutdown(id, &buf));
    }
    try testing.expect(!s.isDraining());
    try testing.expectEqual(@as(?u64, null), s.goaway_id);
}

test "Shutdown.initiateShutdown: state unchanged when buffer is too small" {
    var s: Shutdown = .{};
    var small: [2]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, s.initiateShutdown(max_goaway_id, &small));
    try testing.expect(!s.isDraining());
    try testing.expectEqual(@as(?u64, null), s.goaway_id);

    var buf: [16]u8 = undefined;
    _ = try s.initiateShutdown(100, &buf);
    try testing.expectError(error.BufferTooSmall, s.initiateShutdown(64, &small));
    try testing.expectEqual(@as(?u64, 100), s.goaway_id);
}

test "Shutdown.requestStarted: streams below the GOAWAY ID are served while draining" {
    var s: Shutdown = .{};
    var buf: [16]u8 = undefined;
    _ = try s.initiateShutdown(8, &buf);
    try s.requestStarted(0);
    try s.requestStarted(4);
    try testing.expectEqual(@as(usize, 2), s.in_flight);
}

test "Shutdown.requestStarted: streams at or above the GOAWAY ID are rejected" {
    var s: Shutdown = .{};
    var buf: [16]u8 = undefined;
    _ = try s.initiateShutdown(8, &buf);
    try testing.expectError(error.RequestRejected, s.requestStarted(8));
    try testing.expectError(error.RequestRejected, s.requestStarted(12));
    try testing.expectEqual(@as(usize, 0), s.in_flight);
}

test "Shutdown.requestFinished: closes after finishShutdown when last request ends" {
    var s: Shutdown = .{};
    try s.requestStarted(0);
    var buf: [16]u8 = undefined;
    _ = try s.initiateShutdown(4, &buf);
    try s.finishShutdown();
    try testing.expect(s.isDraining());
    s.requestFinished();
    try testing.expect(s.isClosed());
}

test "Shutdown: no GOAWAY after finishShutdown or close" {
    var s: Shutdown = .{};
    var buf: [16]u8 = undefined;
    try testing.expectError(error.InvalidState, s.finishShutdown());
    _ = try s.initiateShutdown(0, &buf);
    try s.finishShutdown();
    try testing.expectError(error.InvalidState, s.initiateShutdown(0, &buf));
    // A late stream at or above the GOAWAY ID is rejected, not InvalidState.
    try testing.expectError(error.RequestRejected, s.requestStarted(0));
}

test "Shutdown.requestStarted: non client-bidi stream IDs are rejected" {
    var s: Shutdown = .{};
    for ([_]u64{ 1, 2, 3, 6 }) |id| {
        try testing.expectError(error.InvalidStreamId, s.requestStarted(id));
    }
    try testing.expectEqual(@as(usize, 0), s.in_flight);
}
