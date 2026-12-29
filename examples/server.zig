//! Minimal HTTP/3 server: zhttp3 on the sans-I/O QUIC library zquic.
//!
//! This file owns the UDP socket and the QUIC connections. zhttp3 owns the
//! HTTP/3 layer: the control stream, request streams, dispatch and GOAWAY.
//! It is an example, not a production server: one thread, no address
//! validation, and a few fixed limits.
//!
//! Usage: example-server --cert cert.pem --key key.pem [--host 127.0.0.1] [--port 4433]
//!
//! SIGINT or SIGTERM sends GOAWAY, waits up to 2 s for the requests in flight
//! and exits.

const std = @import("std");
const quic = @import("zquic");
const http3 = @import("http3");
const server = @import("server");

const net = std.Io.net;
const Allocator = std.mem.Allocator;
const H3Error = http3.H3Error;
const log = std.log.scoped(.example);

// ---- Routes ---------------------------------------------------------------

fn healthz(_: *const server.Request, res: *server.Response) void {
    res.body = "ok\n";
}

/// A reply to HEAD has no body.
fn healthzHead(_: *const server.Request, _: *server.Response) void {}

fn echo(req: *const server.Request, res: *server.Response) void {
    res.body = req.body;
}

const Routes = server.Router(.{
    .{ "GET", "/healthz", healthz },
    .{ "HEAD", "/healthz", healthzHead },
    .{ "GET", "/v1/get", server.handlers.kv.kvGet },
    .{ "POST", "/v1/set", server.handlers.kv.kvSet },
    .{ "POST", "/echo", echo },
});

// ---- Limits ---------------------------------------------------------------

const max_sessions = 16;
/// Request streams and unidirectional streams a client may have open. zquic
/// keeps them in one table, together with our control stream.
const max_requests = 20;
const max_uni_streams = 8;

const Quic = quic.Connection(32);
/// The largest datagram zquic reads or writes.
const max_datagram = 1500;

const h3_config: http3.connection.Config = .{
    .max_request_header_block = 8 * 1024,
    .max_request_body_size = 24 * 1024,
    .max_request_skipped_size = 4 * 1024,
};
const H3 = http3.connection.Connection(h3_config);

/// No request `processRequest` accepts is longer than this.
const max_request_len = 16 + h3_config.max_request_header_block +
    h3_config.max_request_body_size + h3_config.max_request_skipped_size;
/// Holds the largest frame `processUniStream` waits for, with its header.
const max_uni_buffered = 16 + @max(
    http3.connection.max_settings_payload_len,
    http3.connection.max_priority_update_payload_len,
);

/// The first server-initiated unidirectional stream (RFC 9000 §2.1). With no
/// QPACK dynamic table, the control stream is the only one we need.
const control_stream_id: u62 = 3;

// ---- Per-stream state -----------------------------------------------------

const Request = struct {
    id: u62,
    state: enum {
        /// Buffering until the client's FIN.
        receiving,
        /// Writing `out`.
        responding,
        /// Answered or aborted. Whatever still arrives is discarded.
        done,
    },
    in: std.ArrayList(u8) = .empty,
    // Allow /echo to return a full request body, plus frame and header bytes.
    out: [h3_config.max_request_body_size + 1024]u8 = undefined,
    out_len: usize = 0,
    sent: usize = 0,
};

// Report HTTP/3 DATA frames separately from QUIC's stream chunks so the
// interop checks can verify how the client split its body.
fn logMultiFrameBody(request: []const u8) void {
    var remaining = request;
    var frames: usize = 0;
    var bytes: usize = 0;
    while (remaining.len > 0) {
        const header = http3.frame.parseHeader(remaining) catch return;
        remaining = remaining[header.header_len..];
        if (header.payload_len > remaining.len) return;
        const len: usize = @intCast(header.payload_len);
        if (header.frame_type == http3.FrameType.data and len != 0) {
            frames += 1;
            bytes += len;
        }
        remaining = remaining[len..];
    }
    if (frames > 1) log.info("received {d} body bytes across {d} DATA frames", .{ bytes, frames });
}

const UniStream = struct {
    id: u62,
    h3: http3.UniStream = .{},
    buffered: std.ArrayList(u8) = .empty,
};

// ---- One connection -------------------------------------------------------

const Session = struct {
    quic: Quic,
    h3: H3 = .{},
    requests: [max_requests]?Request = @splat(null),
    uni: [max_uni_streams]?UniStream = @splat(null),
    control_sent: bool = false,
    /// One past the highest request stream accepted: the GOAWAY stream ID.
    next_request_id: u62 = 0,
    goaway: [32]u8 = undefined,
    goaway_len: usize = 0,
    closed: bool = false,

    fn create(gpa: Allocator, config: quic.Config, io: std.Io) !*Session {
        const s = try gpa.create(Session);
        errdefer gpa.destroy(s);
        s.* = .{ .quic = undefined };
        try s.quic.acceptInto(config, io);
        return s;
    }

    fn destroy(s: *Session, gpa: Allocator) void {
        for (&s.requests) |*slot| if (slot.*) |*r| r.in.deinit(gpa);
        for (&s.uni) |*slot| if (slot.*) |*u| u.buffered.deinit(gpa);
        s.quic.deinit();
        gpa.destroy(s);
    }

    /// Close the connection with an HTTP/3 error code. Nothing more is processed
    /// on it, including requests already received.
    fn close(s: *Session, code: H3Error) void {
        s.closed = true;
        if (code != .no_error) log.warn("closing connection: H3 error 0x{x}", .{@backingInt(code)});
        s.quic.close(@intCast(@backingInt(code)), true, "") catch {};
    }

    fn act(s: *Session, stream_id: u62, action: http3.Action) void {
        switch (action) {
            .close_connection => |code| s.close(code),
            .reset_stream => |code| s.reset(stream_id, code),
        }
    }

    /// Abort our side of a request stream. zquic cannot send STOP_SENDING, so
    /// the rest of the request is read and discarded.
    fn reset(s: *Session, stream_id: u62, code: H3Error) void {
        s.quic.resetStream(stream_id, @intCast(@backingInt(code))) catch {};
    }

    fn handleEvents(s: *Session, gpa: Allocator) void {
        while (s.quic.pollEvent()) |event| {
            // Keep draining after a close, but act on nothing else.
            if (s.closed) continue;
            switch (event) {
                .connected => s.sendControlStream(),
                .stream_data => |e| switch (e.stream_id & 3) {
                    0 => s.onRequestData(gpa, e.stream_id),
                    2 => s.onUniData(gpa, e.stream_id),
                    else => {},
                },
                .stream_reset => |e| switch (e.stream_id & 3) {
                    0 => s.onRequestReset(gpa, e.stream_id),
                    2 => s.onUniClosed(e.stream_id),
                    else => {},
                },
                // zquic answers a STOP_SENDING by resetting the stream, which
                // `flush` notices. Our control stream must stay open.
                .stop_sending => |e| if (e.stream_id == control_stream_id) {
                    s.close(.closed_critical_stream);
                },
                .connection_closed, .idle_timed_out => s.closed = true,
                .path_migrated, .retry_sent => {},
            }
        }
    }

    fn sendControlStream(s: *Session) void {
        if (s.control_sent or !s.quic.isEstablished()) return;
        var buf: [64]u8 = undefined;
        const n = s.h3.buildControlStreamOpening(&buf) catch return s.close(.internal_error);
        s.quic.streamSend(control_stream_id, buf[0..n], false) catch return;
        s.control_sent = true;
    }

    // ---- Request streams ----

    fn findRequest(s: *Session, id: u62) ?*Request {
        for (&s.requests) |*slot| if (slot.*) |*r| {
            if (r.id == id) return r;
        };
        return null;
    }

    fn newRequest(s: *Session, id: u62) ?*Request {
        for (&s.requests) |*slot| if (slot.* == null) {
            slot.* = .{ .id = id, .state = .receiving };
            const r = &slot.*.?;
            if (s.h3.requestStarted(id)) {
                s.next_request_id = @max(s.next_request_id, id +| 4);
            } else |err| {
                r.state = .done;
                s.act(id, http3.connection.requestAction(err, ""));
            }
            return r;
        };
        return null;
    }

    /// Stop working on a request: it counts as finished for GOAWAY.
    fn finish(s: *Session, gpa: Allocator, r: *Request) void {
        if (r.state == .done) return;
        r.state = .done;
        r.in.clearAndFree(gpa);
        s.h3.requestFinished();
    }

    fn onRequestData(s: *Session, gpa: Allocator, id: u62) void {
        const r = s.findRequest(id) orelse s.newRequest(id) orelse {
            // zquic enforces the stream limit, so this is not expected.
            return s.reset(id, .request_rejected);
        };

        // The data has to be read now: zquic may lend it from the datagram.
        var chunk: [2048]u8 = undefined;
        while (true) {
            const n = s.quic.streamRecv(id, &chunk);
            if (n == 0) break;
            if (r.state != .receiving) continue;
            if (r.in.items.len + n > max_request_len) {
                s.reset(id, .excessive_load);
                s.finish(gpa, r);
                continue;
            }
            r.in.appendSlice(gpa, chunk[0..n]) catch {
                s.reset(id, .internal_error);
                s.finish(gpa, r);
            };
        }

        if (r.state != .receiving or !s.quic.streamFinished(id)) return;
        if (s.h3.processRequest(r.in.items, &r.out, Routes.dispatch)) |n| {
            logMultiFrameBody(r.in.items);
            r.out_len = n;
            r.state = .responding;
            r.in.clearAndFree(gpa);
        } else |err| {
            s.act(id, http3.connection.requestAction(err, r.in.items));
            s.finish(gpa, r);
        }
    }

    /// The client cancelled the request: drop it, with any response not yet sent.
    fn onRequestReset(s: *Session, gpa: Allocator, id: u62) void {
        if (s.findRequest(id)) |r| s.finish(gpa, r);
        // zquic frees the stream only once our side has ended too.
        s.reset(id, .request_cancelled);
    }

    /// Send as much of each response as zquic takes now.
    fn flush(s: *Session, gpa: Allocator) void {
        for (&s.requests) |*slot| {
            const r = if (slot.*) |*r| r else continue;
            const stream = s.quic.streams.get(r.id) orelse {
                // zquic freed the stream, so nothing more arrives on it.
                s.finish(gpa, r);
                r.in.deinit(gpa);
                slot.* = null;
                continue;
            };
            if (r.state != .responding) continue;
            if (stream.send_reset) {
                s.finish(gpa, r);
                continue;
            }
            while (r.sent < r.out_len) {
                // streamSend takes all or nothing, so offer no more than the
                // client's stream window has left. Offer at least one byte, so
                // that zquic tells the client when we are blocked.
                const window = @max(stream.send_max -| stream.send_offset, 1);
                const end = r.sent + @min(1000, window, r.out_len - r.sent);
                s.quic.streamSend(r.id, r.out[r.sent..end], end == r.out_len) catch |err| switch (err) {
                    // Blocked for now: try again on a later turn.
                    error.CongestionWindowFull,
                    error.BufferFull,
                    error.StreamNotWritable,
                    error.AmplificationLimitExceeded,
                    => break,
                    else => {
                        log.warn("send failed: {t}", .{err});
                        s.reset(r.id, .internal_error);
                        s.finish(gpa, r);
                        break;
                    },
                };
                r.sent = end;
            }
            if (r.sent == r.out_len) s.finish(gpa, r);
        }
    }

    // ---- The client's unidirectional streams ----

    fn findUni(s: *Session, id: u62) ?*UniStream {
        for (&s.uni) |*slot| if (slot.*) |*u| {
            if (u.id == id) return u;
        };
        return null;
    }

    fn newUni(s: *Session, id: u62) ?*UniStream {
        // Reuse the entries of streams zquic has freed.
        for (&s.uni) |*slot| {
            if (slot.*) |*u| {
                if (s.quic.streams.get(u.id) != null) continue;
                u.buffered.clearRetainingCapacity();
                u.* = .{ .id = id, .buffered = u.buffered };
            } else slot.* = .{ .id = id };
            return &slot.*.?;
        }
        return null;
    }

    fn onUniData(s: *Session, gpa: Allocator, id: u62) void {
        const u = s.findUni(id) orelse s.newUni(id) orelse return s.close(.internal_error);

        var chunk: [2048]u8 = undefined;
        while (!s.closed) {
            const n = s.quic.streamRecv(id, &chunk);
            if (n == 0) break;
            u.buffered.appendSlice(gpa, chunk[0..n]) catch return s.close(.internal_error);
            const used = s.h3.processUniStream(&u.h3, u.buffered.items) catch |err| {
                return s.act(id, http3.connection.uniStreamAction(err));
            };
            // The QPACK streams carry nothing we use without a dynamic table.
            const discard = switch (u.h3.kind) {
                .qpack_encoder, .qpack_decoder => u.buffered.items.len,
                else => used,
            };
            u.buffered.replaceRangeAssumeCapacity(0, discard, "");
            if (u.buffered.items.len > max_uni_buffered) return s.close(.excessive_load);
        }

        if (s.quic.streamFinished(id)) s.onUniClosed(id);
    }

    fn onUniClosed(s: *Session, id: u62) void {
        const u = s.findUni(id) orelse return;
        s.h3.uniStreamClosed(&u.h3) catch |err| s.act(id, http3.connection.uniStreamAction(err));
    }

    // ---- Shutdown ----

    fn startShutdown(s: *Session) void {
        // Without a control stream there is nowhere to put GOAWAY.
        if (!s.control_sent) return s.close(.no_error);
        s.goaway_len = s.h3.initiateShutdown(s.next_request_id, &s.goaway) catch
            return s.close(.internal_error);
        s.h3.finishShutdown() catch return s.close(.internal_error);
    }

    /// Run whatever does not depend on a new datagram.
    fn poll(s: *Session, gpa: Allocator, now_ns: i64) void {
        s.quic.tick(now_ns);
        s.handleEvents(gpa);
        if (s.closed) return;
        s.sendControlStream();
        if (s.goaway_len > 0) {
            if (s.quic.streamSend(control_stream_id, s.goaway[0..s.goaway_len], false)) {
                s.goaway_len = 0;
            } else |_| {}
        }
        s.flush(gpa);
        // Every request is answered and zquic has freed its stream, which it
        // does once the response is acknowledged.
        if (s.h3.isClosed() and s.goaway_len == 0) {
            for (&s.requests) |*slot| if (slot.* != null) return;
            s.close(.no_error);
        }
    }

    fn send(s: *Session, sock: *const net.Socket, io: std.Io) void {
        var out: [max_datagram]u8 = undefined;
        while (true) {
            const n = s.quic.send(&out, nowNs(io));
            if (n == 0) break;
            const dest = toIpAddress(s.quic.sendAddr());
            sock.send(io, &dest, out[0..n]) catch |err| log.debug("send: {t}", .{err});
        }
    }
};

// ---- UDP ------------------------------------------------------------------

fn nowNs(io: std.Io) i64 {
    return @truncate(std.Io.Clock.awake.now(io).nanoseconds);
}

fn toSocketAddr(addr: net.IpAddress) quic.SocketAddr {
    return switch (addr) {
        .ip4 => |a| .{ .v4 = .{ .addr = a.bytes, .port = a.port } },
        .ip6 => |a| .{ .v6 = .{ .addr = a.bytes, .port = a.port } },
    };
}

fn toIpAddress(addr: quic.SocketAddr) net.IpAddress {
    return switch (addr) {
        .v4 => |a| .{ .ip4 = .{ .bytes = a.addr, .port = a.port } },
        .v6 => |a| .{ .ip6 = .{ .bytes = a.addr, .port = a.port } },
    };
}

/// The destination connection ID of a datagram.
fn destinationCid(data: []const u8) ?[]const u8 {
    if (data.len == 0) return null;
    if (quic.packet.isLongHeader(data[0])) {
        if (data.len < 6 or data[5] > 20 or data.len < 6 + @as(usize, data[5])) return null;
        return data[6..][0..data[5]];
    }
    if (data.len < 1 + quic.connection_id.len) return null;
    return data[1..][0..quic.connection_id.len];
}

fn findSession(sessions: []const ?*Session, cid: []const u8) ?*Session {
    for (sessions) |slot| {
        const s = slot orelse continue;
        if (s.quic.acceptsLocalCid(cid)) return s;
        // Until the client learns our ID it uses the one it made up.
        if (std.mem.eql(u8, s.quic.first_initial_dcid[0..s.quic.first_initial_dcid_len], cid)) return s;
    }
    return null;
}

// ---- Certificate ----------------------------------------------------------

/// Decode the first PEM block with `label` into `out`.
fn pemBlock(pem: []const u8, comptime label: []const u8, out: []u8) ![]u8 {
    const begin = "-----BEGIN " ++ label ++ "-----";
    const start = (std.mem.find(u8, pem, begin) orelse return error.PemBlockNotFound) + begin.len;
    const len = std.mem.find(u8, pem[start..], "-----END " ++ label ++ "-----") orelse
        return error.PemBlockNotFound;
    const decoder = std.base64.standard.decoderWithIgnore(" \t\r\n");
    return out[0..try decoder.decode(out, pem[start..][0..len])];
}

/// The private scalar of an unencrypted PKCS#8 P-256 key (RFC 5958, RFC 5915).
fn p256PrivateKey(der: []const u8) ![32]u8 {
    const Element = std.crypto.Certificate.der.Element;
    const id_ec_p256 = "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01" ++ "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";

    const info = try Element.parse(der, 0);
    const version = try Element.parse(der, info.slice.start);
    const algorithm = try Element.parse(der, version.slice.end);
    if (!std.mem.eql(u8, der[algorithm.slice.start..algorithm.slice.end], id_ec_p256))
        return error.NotAP256Key;
    const wrapper = try Element.parse(der, algorithm.slice.end);
    const ec_key = try Element.parse(der, wrapper.slice.start);
    const ec_version = try Element.parse(der, ec_key.slice.start);
    const scalar = try Element.parse(der, ec_version.slice.end);
    if (scalar.slice.end - scalar.slice.start != 32) return error.NotAP256Key;
    return der[scalar.slice.start..][0..32].*;
}

// ---- Main -----------------------------------------------------------------

var stop_requested: std.atomic.Value(bool) = .init(false);

fn requestStop(_: std.posix.SIG) callconv(.c) void {
    stop_requested.store(true, .monotonic);
}

const usage = "usage: example-server --cert <cert.pem> --key <key.pem> [--host <ip>] [--port <port>]\n";

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const arena = init.arena.allocator();

    var cert_path: ?[]const u8 = null;
    var key_path: ?[]const u8 = null;
    var host: []const u8 = "127.0.0.1";
    var port: u16 = 4433;
    const args = try init.minimal.args.toSlice(arena);
    var i: usize = 1;
    while (i < args.len) : (i += 2) {
        if (i + 1 >= args.len) {
            std.debug.print(usage, .{});
            std.process.exit(2);
        }
        const value = args[i + 1];
        if (std.mem.eql(u8, args[i], "--cert")) {
            cert_path = value;
        } else if (std.mem.eql(u8, args[i], "--key")) {
            key_path = value;
        } else if (std.mem.eql(u8, args[i], "--host")) {
            host = value;
        } else if (std.mem.eql(u8, args[i], "--port")) {
            port = try std.fmt.parseInt(u16, value, 10);
        } else {
            std.debug.print(usage, .{});
            std.process.exit(2);
        }
    }
    if (cert_path == null or key_path == null) {
        std.debug.print(usage, .{});
        std.process.exit(2);
    }

    const dir = std.Io.Dir.cwd();
    const cert_pem = try dir.readFileAlloc(io, cert_path.?, arena, .limited(64 * 1024));
    const key_pem = try dir.readFileAlloc(io, key_path.?, arena, .limited(8 * 1024));
    const cert_der = try pemBlock(cert_pem, "CERTIFICATE", try arena.alloc(u8, cert_pem.len));
    const key_der = try pemBlock(key_pem, "PRIVATE KEY", try arena.alloc(u8, key_pem.len));

    const config: quic.Config = .{
        .alpn = "h3",
        .cert_der = cert_der,
        .cert_seed = try p256PrivateKey(key_der),
        .cert_key_algorithm = .p256,
        .initial_max_streams_bidi = max_requests,
        .initial_max_streams_uni = max_uni_streams,
    };

    const action: std.posix.Sigaction = .{
        .handler = .{ .handler = requestStop },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.INT, &action, null);
    std.posix.sigaction(.TERM, &action, null);

    const address = try net.IpAddress.parse(host, port);
    const sock = try address.bind(io, .{ .mode = .dgram });
    defer sock.close(io);
    log.info("listening on {s} port {d}", .{ host, port });

    var sessions: [max_sessions]?*Session = @splat(null);
    defer for (sessions) |slot| if (slot) |s| s.destroy(gpa);

    var datagram: [max_datagram]u8 = undefined;
    var stop_deadline: ?i64 = null;
    while (true) {
        // Wake for the next timer, and often enough to retry blocked sends
        // and to notice a signal.
        var deadline = nowNs(io) + 100 * std.time.ns_per_ms;
        for (sessions) |slot| {
            const s = slot orelse continue;
            if (s.quic.nextTimeout()) |t| deadline = @min(deadline, t);
            for (&s.requests) |*request| if (request.*) |*r| {
                if (r.state == .responding) deadline = @min(deadline, nowNs(io) + std.time.ns_per_ms);
            };
        }
        const timeout: std.Io.Timeout = .{ .deadline = .{ .raw = .{ .nanoseconds = deadline }, .clock = .awake } };

        if (sock.receiveTimeout(io, &datagram, timeout)) |message| {
            const data = message.data;
            // Nothing can be sent back to source port 0.
            const dcid = if (message.from.getPort() == 0) null else destinationCid(data);
            if (dcid) |cid| {
                var session = findSession(&sessions, cid);
                // A client's first datagram is at least 1200 bytes (RFC 9000 §14.1).
                if (session == null and stop_deadline == null and data.len >= 1200 and
                    quic.packet.isLongHeader(data[0]))
                {
                    for (&sessions) |*slot| if (slot.* == null) {
                        slot.* = try Session.create(gpa, config, io);
                        session = slot.*;
                        break;
                    };
                }
                if (session) |s| {
                    s.quic.receive(data, toSocketAddr(message.from), nowNs(io), 0, io) catch |err|
                        log.debug("receive: {t}", .{err});
                    // Read stream data before the next datagram overwrites it.
                    s.handleEvents(gpa);
                }
            }
        } else |err| switch (err) {
            error.Timeout => {},
            else => return err,
        }

        if (stop_requested.load(.monotonic) and stop_deadline == null) {
            log.info("shutting down", .{});
            stop_deadline = nowNs(io) + 2 * std.time.ns_per_s;
            for (sessions) |slot| if (slot) |s| s.startShutdown();
        }

        var live: usize = 0;
        for (&sessions) |*slot| {
            const s = slot.* orelse continue;
            s.poll(gpa, nowNs(io));
            s.send(&sock, io);
            // Closing may have queued an event that is still unread.
            s.handleEvents(gpa);
            // Still idle: zquic accepted nothing from the datagram that made
            // this session, so do not let it hold a slot.
            if (s.closed or s.quic.hot.state == .idle) {
                s.destroy(gpa);
                slot.* = null;
            } else live += 1;
        }

        if (stop_deadline) |d| {
            if (live == 0) break;
            if (nowNs(io) >= d) {
                for (sessions) |slot| if (slot) |s| {
                    s.close(.no_error);
                    s.send(&sock, io);
                };
                break;
            }
        }
    }
}
