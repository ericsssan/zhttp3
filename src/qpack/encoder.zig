// QPACK encoder — RFC 9204, static table + optional dynamic table.
//
// Field line representations used:
//   §4.5.2  Indexed Field Line          — exact name+value in static or dynamic table
//   §4.5.4  Literal with Name Reference — name in static or dynamic table, literal value
//   §4.5.6  Literal with Literal Name   — name not in either table
//
// When dyn is null, the header block prefix always has RIC=0 (static-only).
// When dyn is provided, dynamic table entries are referenced where beneficial.

const std = @import("std");
const static_table = @import("static_table.zig");
const int = @import("int.zig");
const huffman = @import("huffman.zig");
const string = @import("string.zig");
const DynamicTable = @import("dynamic_table.zig").DynamicTable;
pub const Field = @import("types.zig").Field;

pub const EncodeError = error{
    /// The output buffer is too small for the header block.
    BufferTooSmall,
    /// The dynamic table's max capacity is under 32 bytes, so it holds no
    /// entries and no non-zero Required Insert Count can be encoded.
    InvalidTableCapacity,
};

/// How a field line is represented on the wire.
const Rep = union(enum) {
    indexed_static: u7,
    indexed_dynamic: u64,
    name_ref_static: struct { idx: u7, value: []const u8 },
    name_ref_dynamic: struct { abs: u64, value: []const u8 },
    literal_name: Field,

    /// Absolute dynamic table index this representation references, if any.
    fn dynamicIndex(self: Rep) ?u64 {
        return switch (self) {
            .indexed_dynamic => |abs| abs,
            .name_ref_dynamic => |r| r.abs,
            else => null,
        };
    }
};

const DynamicMatch = struct {
    abs: u64,
    /// The value matches as well as the name.
    exact: bool,
};

/// The newest dynamic entry matching `field` exactly, or else the newest one
/// matching its name.
fn findDynamic(dyn: *const DynamicTable, field: Field) ?DynamicMatch {
    var name_match: ?DynamicMatch = null;
    var abs = dyn.insert_count;
    while (abs > 0) {
        abs -= 1;
        const entry = dyn.get(abs) orelse break; // this and older are evicted
        if (!std.mem.eql(u8, field.name, entry.name)) continue;
        if (std.mem.eql(u8, field.value, entry.value)) return .{ .abs = abs, .exact = true };
        if (name_match == null) name_match = .{ .abs = abs, .exact = false };
    }
    return name_match;
}

/// Pick the representation for `field`, preferring exact matches over name
/// references and the static table over the dynamic table.
fn chooseRep(field: Field, dyn: ?*const DynamicTable) Rep {
    if (static_table.findExact(field.name, field.value)) |idx| {
        return .{ .indexed_static = idx };
    }
    const match = if (dyn) |d| findDynamic(d, field) else null;
    if (match) |m| {
        if (m.exact) return .{ .indexed_dynamic = m.abs };
    }
    if (static_table.findName(field.name)) |idx| {
        return .{ .name_ref_static = .{ .idx = idx, .value = field.value } };
    }
    if (match) |m| {
        return .{ .name_ref_dynamic = .{ .abs = m.abs, .value = field.value } };
    }
    return .{ .literal_name = field };
}

/// Encodes `fields` into a QPACK header block written to `buf`.
/// `dyn` is the optional dynamic table to use for additional compression.
/// There is no limit on the number of fields beyond the size of `buf`.
/// Returns the number of bytes written.
pub fn encode(
    fields: []const Field,
    buf: []u8,
    dyn: ?*const DynamicTable,
) EncodeError!usize {
    // Pass 1: the Required Insert Count is one past the highest dynamic
    // index referenced. Representations depend only on `fields` and `dyn`,
    // so pass 2 recomputes them instead of storing them. Static-only
    // encoding needs no first pass.
    var ric: u64 = 0;
    if (dyn != null) {
        for (fields) |field| {
            if (chooseRep(field, dyn).dynamicIndex()) |abs| ric = @max(ric, abs + 1);
        }
    }

    // base = insert_count (we always use the current insert count as base,
    // so all relative indices are non-negative).
    const insert_count: u64 = if (dyn) |d| d.insert_count else 0;
    const delta_base: u64 = insert_count - ric; // S=0, always ≥ 0

    // Encode RIC using the wraparound encoding (RFC 9204 §4.5.1.1).
    const encoded_ric: u64 = if (ric == 0) 0 else try encodeRequiredInsertCount(ric, dyn.?.max_capacity);

    // Stage the prefix before writing to buf. If either integer needs more
    // space than remains in this buffer, int.encode returns BufferTooSmall.
    var prefix: [8]u8 = undefined;
    var p_pos: usize = 0;
    p_pos += try int.encode(prefix[p_pos..], 8, encoded_ric);
    p_pos += try int.encode(prefix[p_pos..], 7, delta_base);
    // int.encode leaves the sign bit in the first Delta Base byte at 0.

    if (buf.len < p_pos) return error.BufferTooSmall;
    @memcpy(buf[0..p_pos], prefix[0..p_pos]);
    var pos: usize = p_pos;

    // Pass 2: encode each field line.
    for (fields) |field| {
        pos += try encodeRep(chooseRep(field, dyn), insert_count, buf[pos..]);
    }

    return pos;
}

/// Encode a Required Insert Count for the header block prefix — RFC 9204
/// §4.5.1.1. `max_table_capacity` is the peer decoder's
/// SETTINGS_QPACK_MAX_TABLE_CAPACITY. Returns error.InvalidTableCapacity if
/// `ric` is non-zero but the capacity allows no entries (under 32 bytes).
pub fn encodeRequiredInsertCount(ric: u64, max_table_capacity: usize) error{InvalidTableCapacity}!u64 {
    if (ric == 0) return 0;
    const max_entries: u64 = @as(u64, max_table_capacity) / 32;
    if (max_entries == 0) return error.InvalidTableCapacity;
    return ric % (2 * max_entries) + 1;
}

fn encodeRep(
    rep: Rep,
    insert_count: u64,
    buf: []u8,
) error{BufferTooSmall}!usize {
    return switch (rep) {
        .indexed_static => |idx| {
            // §4.5.2  1 T=1 [6-bit static index]
            const n = try int.encode(buf, 6, idx);
            buf[0] |= 0b1100_0000;
            return n;
        },
        .indexed_dynamic => |abs| {
            // §4.5.2  1 T=0 [6-bit relative index]
            // relative = (base - 1) - abs = insert_count - 1 - abs
            const relative = insert_count - 1 - abs;
            const n = try int.encode(buf, 6, relative);
            buf[0] |= 0b1000_0000; // bit7=1, bit6=T=0
            return n;
        },
        .name_ref_static => |r| {
            // §4.5.4  0 1 N=0 T=1 [4-bit static index] + value
            var p: usize = 0;
            const n = try int.encode(buf[p..], 4, r.idx);
            buf[p] |= 0b0101_0000;
            p += n;
            p += try string.encode(r.value, buf[p..]);
            return p;
        },
        .name_ref_dynamic => |r| {
            // §4.5.4  0 1 N=0 T=0 [4-bit relative index] + value
            const relative = insert_count - 1 - r.abs;
            var p: usize = 0;
            const n = try int.encode(buf[p..], 4, relative);
            buf[p] |= 0b0100_0000; // bit7=0, bit6=1, bit5=N=0, bit4=T=0
            p += n;
            p += try string.encode(r.value, buf[p..]);
            return p;
        },
        .literal_name => |f| encodeLiteralName(f, buf),
    };
}

fn encodeLiteralName(field: Field, buf: []u8) error{BufferTooSmall}!usize {
    var pos: usize = 0;

    const name_huff_len = huffman.encodedLen(field.name);
    const use_name_huff = name_huff_len < field.name.len;
    const name_data_len: u64 = if (use_name_huff) name_huff_len else field.name.len;

    // §4.5.6  0 0 1 N=0 H [3-bit name length prefix]
    const name_hdr_written = try int.encode(buf[pos..], 3, name_data_len);
    buf[pos] |= 0b0010_0000;
    if (use_name_huff) buf[pos] |= 0b0000_1000;
    pos += name_hdr_written;

    const name_end = pos + @as(usize, @intCast(name_data_len));
    if (buf.len < name_end) return error.BufferTooSmall;
    if (use_name_huff) {
        _ = try huffman.encode(field.name, buf[pos..name_end]);
    } else {
        @memcpy(buf[pos..name_end], field.name);
    }
    pos = name_end;

    pos += try string.encode(field.value, buf[pos..]);
    return pos;
}

// ----------------------------------------------------------------------------
// Tests
// ----------------------------------------------------------------------------

test "encode: indexed field line (exact static match)" {
    // :method GET is static index 17 → [0x00, 0x00, 0xd1]
    var buf: [32]u8 = undefined;
    const n = try encode(&.{.{ .name = ":method", .value = "GET" }}, &buf, null);
    try std.testing.expectEqual(@as(usize, 3), n);
    try std.testing.expectEqual(@as(u8, 0x00), buf[0]);
    try std.testing.expectEqual(@as(u8, 0x00), buf[1]);
    try std.testing.expectEqual(@as(u8, 0xd1), buf[2]);
}

test "encode: indexed at index > 62 (multi-byte integer)" {
    // :status 500 = static index 71 → first byte 0xff, second 0x08
    var buf: [32]u8 = undefined;
    const n = try encode(&.{.{ .name = ":status", .value = "500" }}, &buf, null);
    try std.testing.expectEqual(@as(usize, 4), n);
    try std.testing.expectEqual(@as(u8, 0xff), buf[2]);
    try std.testing.expectEqual(@as(u8, 0x08), buf[3]);
}

test "encode: literal with static name reference" {
    var buf: [64]u8 = undefined;
    const n = try encode(&.{.{ .name = ":path", .value = "/hello" }}, &buf, null);
    try std.testing.expect(n > 3);
    try std.testing.expectEqual(@as(u8, 0x51), buf[2]); // NameRef T=1, idx=1
}

test "encode: literal with literal name" {
    var buf: [128]u8 = undefined;
    const n = try encode(&.{.{ .name = "x-custom-header", .value = "foo" }}, &buf, null);
    try std.testing.expect(n > 2);
    try std.testing.expectEqual(@as(u8, 0b001), (buf[2] >> 5) & 0b111);
}

test "encode: multiple fields (static only)" {
    const fields = [_]Field{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "example.com" },
    };
    var buf: [128]u8 = undefined;
    const n = try encode(&fields, &buf, null);
    try std.testing.expect(n > 4);
    try std.testing.expectEqual(@as(u8, 0x00), buf[0]);
    try std.testing.expectEqual(@as(u8, 0x00), buf[1]);
}

test "encode: buffer too small" {
    var buf: [1]u8 = undefined;
    try std.testing.expectError(
        error.BufferTooSmall,
        encode(&.{.{ .name = ":method", .value = "GET" }}, &buf, null),
    );
}

test "encode: dynamic table exact match produces RIC > 0" {
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var dyn = DynamicTable.init(&data, &slots, 512);
    try dyn.setCapacity(512);
    try dyn.insert("x-custom", "value1");

    var buf: [128]u8 = undefined;
    const n = try encode(
        &.{.{ .name = "x-custom", .value = "value1" }},
        &buf,
        &dyn,
    );
    // RIC = 1, MaxEntries = 512/32 = 16 → encoded RIC = 1 mod 32 + 1 = 2
    // (RFC 9204 §4.5.1.1).
    try std.testing.expect(n >= 3);
    try std.testing.expectEqual(@as(u8, 0x02), buf[0]);
    // First field byte: 1 T=0 [6-bit relative=0] = 0b1000_0000 = 0x80
    try std.testing.expectEqual(@as(u8, 0x80), buf[2]);
}

test "encode: dynamic table name reference" {
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var dyn = DynamicTable.init(&data, &slots, 512);
    try dyn.setCapacity(512);
    try dyn.insert("x-custom", "value1");

    // Encode with same name but different value → name-ref to dynamic, literal value.
    var buf: [128]u8 = undefined;
    const n = try encode(
        &.{.{ .name = "x-custom", .value = "value2" }},
        &buf,
        &dyn,
    );
    try std.testing.expect(n >= 3);
    // First field byte: 0 1 N=0 T=0 [4-bit relative=0] = 0b0100_0000 = 0x40
    try std.testing.expectEqual(@as(u8, 0x40), buf[2]);
}

test "encodeRequiredInsertCount: RFC 9204 §4.5.1.1 (#7)" {
    // MaxTableCapacity 220 → MaxEntries 6, FullRange 12 (RFC 9204 Appendix B).
    try std.testing.expectEqual(@as(u64, 0), try encodeRequiredInsertCount(0, 220));
    try std.testing.expectEqual(@as(u64, 3), try encodeRequiredInsertCount(2, 220)); // B.2
    try std.testing.expectEqual(@as(u64, 5), try encodeRequiredInsertCount(4, 220)); // B.4
    try std.testing.expectEqual(@as(u64, 1), try encodeRequiredInsertCount(12, 220));
    try std.testing.expectEqual(@as(u64, 9), try encodeRequiredInsertCount(20, 220));
}

// ---- Regression tests: QPACK and header-limit cleanups (#31) --------------

test "encodeRequiredInsertCount: capacity under 32 returns InvalidTableCapacity (#31)" {
    // MaxEntries = capacity / 32 = 0 used to trip an assert, or divide by
    // zero in ReleaseFast.
    try std.testing.expectError(error.InvalidTableCapacity, encodeRequiredInsertCount(1, 0));
    try std.testing.expectError(error.InvalidTableCapacity, encodeRequiredInsertCount(5, 31));
    // RIC 0 needs no table at all.
    try std.testing.expectEqual(@as(u64, 0), try encodeRequiredInsertCount(0, 0));
    try std.testing.expectEqual(@as(u64, 2), try encodeRequiredInsertCount(1, 32));
}

test "encode: more than 64 fields round-trips (#31)" {
    const decoder = @import("decoder.zig");
    var names: [100][8]u8 = undefined;
    var fields: [100]Field = undefined;
    for (&fields, 0..) |*f, i| {
        f.* = .{ .name = try std.fmt.bufPrint(&names[i], "x-h{d}", .{i}), .value = "v" };
    }

    var buf: [2048]u8 = undefined;
    const n = try encode(&fields, &buf, null);

    var out: [100]Field = undefined;
    var strings: [2048]u8 = undefined;
    try std.testing.expectEqual(fields.len, try decoder.decode(buf[0..n], &out, &strings, null));
    for (fields, out) |want, got| {
        try std.testing.expectEqualStrings(want.name, got.name);
        try std.testing.expectEqualStrings(want.value, got.value);
    }
}

test "encode: more than 64 fields with the dynamic table round-trips (#31)" {
    const decoder = @import("decoder.zig");
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var dyn = DynamicTable.init(&data, &slots, 512);
    try dyn.setCapacity(512);
    try dyn.insert("x-a", "1");
    try dyn.insert("x-b", "2");

    // 80 fields alternating a dynamic exact match and a dynamic name ref.
    var fields: [80]Field = undefined;
    for (&fields, 0..) |*f, i| {
        f.* = if (i % 2 == 0) .{ .name = "x-a", .value = "1" } else .{ .name = "x-b", .value = "other" };
    }

    var buf: [1024]u8 = undefined;
    const n = try encode(&fields, &buf, &dyn);
    // RIC = 2 (x-b is absolute index 1), MaxEntries 16 → encoded 2 mod 32 + 1.
    try std.testing.expectEqual(@as(u8, 0x03), buf[0]);

    var out: [80]Field = undefined;
    var strings: [256]u8 = undefined;
    try std.testing.expectEqual(fields.len, try decoder.decode(buf[0..n], &out, &strings, &dyn));
    for (fields, out) |want, got| {
        try std.testing.expectEqualStrings(want.name, got.name);
        try std.testing.expectEqualStrings(want.value, got.value);
    }
}

// ---- Representation choice ------------------------------------------------

test "chooseRep: an older dynamic exact match beats a newer name match" {
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var dyn = DynamicTable.init(&data, &slots, 512);
    try dyn.setCapacity(512);
    try dyn.insert("x-a", "1"); // 0
    try dyn.insert("x-a", "2"); // 1

    const field: Field = .{ .name = "x-a", .value = "1" };
    try std.testing.expectEqual(Rep{ .indexed_dynamic = 0 }, chooseRep(field, &dyn));
}

test "chooseRep: the newest dynamic match wins" {
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var dyn = DynamicTable.init(&data, &slots, 512);
    try dyn.setCapacity(512);
    try dyn.insert("x-a", "1"); // 0
    try dyn.insert("x-a", "1"); // 1
    try dyn.insert("x-a", "2"); // 2
    try dyn.insert("x-b", "3"); // 3

    const exact: Field = .{ .name = "x-a", .value = "1" };
    try std.testing.expectEqual(Rep{ .indexed_dynamic = 1 }, chooseRep(exact, &dyn));
    const name_only: Field = .{ .name = "x-a", .value = "other" };
    try std.testing.expectEqual(
        Rep{ .name_ref_dynamic = .{ .abs = 2, .value = name_only.value } },
        chooseRep(name_only, &dyn),
    );
}

test "chooseRep: static and dynamic table precedence" {
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var dyn = DynamicTable.init(&data, &slots, 512);
    try dyn.setCapacity(512);
    try dyn.insert(":method", "GET"); // 0, also an exact static entry
    try dyn.insert(":path", "/a"); // 1, name in the static table

    // Static exact, then dynamic exact, then static name.
    const static_exact: Field = .{ .name = ":method", .value = "GET" };
    try std.testing.expectEqual(Rep{ .indexed_static = 17 }, chooseRep(static_exact, &dyn));
    const dynamic_exact: Field = .{ .name = ":path", .value = "/a" };
    try std.testing.expectEqual(Rep{ .indexed_dynamic = 1 }, chooseRep(dynamic_exact, &dyn));
    const static_name: Field = .{ .name = ":path", .value = "/b" };
    try std.testing.expectEqual(
        Rep{ .name_ref_static = .{ .idx = 1, .value = static_name.value } },
        chooseRep(static_name, &dyn),
    );
}

test "chooseRep: empty and evicted entries are not referenced" {
    var data: [64]u8 = undefined;
    var slots: [4]DynamicTable.Slot = undefined;
    var dyn = DynamicTable.init(&data, &slots, 40);
    try dyn.setCapacity(40);

    const field: Field = .{ .name = "x-a", .value = "1" };
    try std.testing.expectEqual(Rep{ .literal_name = field }, chooseRep(field, &dyn));
    try dyn.insert("x-a", "1"); // 0
    try dyn.insert("x-b", "2"); // 1, evicts 0
    try std.testing.expectEqual(Rep{ .literal_name = field }, chooseRep(field, &dyn));
    const kept: Field = .{ .name = "x-b", .value = "2" };
    try std.testing.expectEqual(Rep{ .indexed_dynamic = 1 }, chooseRep(kept, &dyn));
}
