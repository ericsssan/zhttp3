// QPACK decoder — RFC 9204, static table + optional dynamic table.
//
// Accepts header blocks with any Required Insert Count and Base.
//
// Field line representations handled:
//   §4.5.2  Indexed Field Line                  (static T=1, dynamic T=0)
//   §4.5.3  Indexed Field Line (post-base)       (dynamic, post-base index)
//   §4.5.4  Literal with Name Reference          (static T=1, dynamic T=0)
//   §4.5.5  Literal with Post-Base Name Ref      (dynamic, post-base index)
//   §4.5.6  Literal with Literal Name
//
// When dyn is null, any representation that references the dynamic table
// returns error.DynamicTableRequired.
//
// When dyn is provided and the Required Insert Count is above dyn.insert_count,
// returns error.BlockedStream (RFC 9204 §2.1.2): the caller must buffer the
// header block and retry after the encoder stream delivers the inserts.
//
// Every dynamic table reference must name an absolute index below the
// Required Insert Count (§2.2.3); others return error.InvalidInput.

const std = @import("std");
const static_table = @import("static_table.zig");
const int = @import("int.zig");
const huffman = @import("huffman.zig");
const string = @import("string.zig");
const DynamicTable = @import("dynamic_table.zig").DynamicTable;
pub const Field = @import("types.zig").Field;

pub const DecodeError = error{
    /// Header block references the dynamic table and dyn is null.
    DynamicTableRequired,
    /// The Required Insert Count is above dyn.insert_count; the stream is
    /// blocked until the encoder stream delivers the missing inserts.
    BlockedStream,
    /// Malformed header block (invalid index, bad encoding, etc.).
    InvalidInput,
    /// Input is truncated.
    Incomplete,
    /// Integer overflow in a length or index field.
    Overflow,
    /// Invalid Huffman code.
    InvalidCode,
    /// EOS symbol appeared in a header string value.
    EosInValue,
    /// The header block has more field lines than `out_fields` can hold.
    TooManyFields,
    /// The `strings` scratch buffer is too small for the Huffman-decoded data.
    BufferTooSmall,
};

/// Decodes a QPACK header block from `buf` into `out_fields`.
///
/// `strings` is a scratch buffer for Huffman-decoded string data.
/// `dyn` is the optional dynamic table; pass null for static-only decoding.
/// Its `max_capacity` must be the SETTINGS_QPACK_MAX_TABLE_CAPACITY this
/// decoder advertised, since the Required Insert Count encoding depends on it.
///
/// Returns the number of fields written to `out_fields`, or
/// error.TooManyFields if the block has more field lines than fit in it.
pub fn decode(
    buf: []const u8,
    out_fields: []Field,
    strings: []u8,
    dyn: ?*const DynamicTable,
) DecodeError!usize {
    var pos: usize = 0;
    var str_pos: usize = 0;
    var field_count: usize = 0;

    // ---- Header block prefix (§4.5.1) ----------------------------------------

    // Required Insert Count (8-bit prefix integer).
    if (pos >= buf.len) return error.Incomplete;
    const ric_encoded = try int.decode(buf[pos..], 8);
    pos += ric_encoded.consumed;

    // S bit (bit7 of this byte) + Delta Base (7-bit prefix integer).
    if (pos >= buf.len) return error.Incomplete;
    const s_bit: u1 = @intCast((buf[pos] >> 7) & 1);
    const delta_base_r = try int.decode(buf[pos..], 7);
    pos += delta_base_r.consumed;

    // Decode the actual Required Insert Count.
    const actual_ric: u64 = if (ric_encoded.value == 0) 0 else blk: {
        const d = dyn orelse return error.DynamicTableRequired;
        const ric = try decodeRequiredInsertCount(ric_encoded.value, d.max_capacity, d.insert_count);
        // §2.1.2: the inserts this block depends on haven't arrived yet.
        if (ric > d.insert_count) return error.BlockedStream;
        break :blk ric;
    };

    // Compute base.
    const actual_base: u64 = if (s_bit == 0)
        std.math.add(u64, actual_ric, delta_base_r.value) catch return error.InvalidInput
    else blk: {
        if (delta_base_r.value >= actual_ric) return error.InvalidInput;
        break :blk actual_ric - delta_base_r.value - 1;
    };

    // ---- Field lines ---------------------------------------------------------

    while (pos < buf.len) {
        if (field_count >= out_fields.len) return error.TooManyFields;
        const byte = buf[pos];

        if ((byte & 0x80) != 0) {
            // §4.5.2  Indexed Field Line: 1 T [6-bit index]
            const t_bit = (byte >> 6) & 1;
            if (t_bit == 0) {
                // Dynamic table: relative index.
                if (dyn == null) return error.DynamicTableRequired;
                const idx = try int.decode(buf[pos..], 6);
                pos += idx.consumed;
                const entry = try dynEntry(dyn.?, actual_ric, actual_base, idx.value, false);
                out_fields[field_count] = .{ .name = entry.name, .value = entry.value };
            } else {
                // Static table.
                const idx = try int.decode(buf[pos..], 6);
                pos += idx.consumed;
                if (idx.value > 98) return error.InvalidInput;
                const entry = static_table.get(@intCast(idx.value)).?;
                out_fields[field_count] = .{ .name = entry.name, .value = entry.value };
            }
            field_count += 1;
        } else if ((byte & 0x40) != 0) {
            // §4.5.4  Literal Field Line with Name Reference: 0 1 N T [4-bit index]
            const t_bit = (byte >> 4) & 1;
            if (t_bit == 0) {
                // Dynamic table name reference.
                if (dyn == null) return error.DynamicTableRequired;
                const idx = try int.decode(buf[pos..], 4);
                pos += idx.consumed;
                const entry = try dynEntry(dyn.?, actual_ric, actual_base, idx.value, false);

                const val = try string.decode(buf[pos..], strings[str_pos..]);
                pos += val.consumed;
                if (val.huffman_decoded) str_pos += val.value.len;

                out_fields[field_count] = .{ .name = entry.name, .value = val.value };
            } else {
                // Static table name reference.
                const idx = try int.decode(buf[pos..], 4);
                pos += idx.consumed;
                if (idx.value > 98) return error.InvalidInput;
                const entry = static_table.get(@intCast(idx.value)).?;

                const val = try string.decode(buf[pos..], strings[str_pos..]);
                pos += val.consumed;
                if (val.huffman_decoded) str_pos += val.value.len;

                out_fields[field_count] = .{ .name = entry.name, .value = val.value };
            }
            field_count += 1;
        } else if ((byte & 0x20) != 0) {
            // §4.5.6  Literal Field Line with Literal Name: 0 0 1 N H [3-bit name len]
            const name_is_huffman = (byte & 0x08) != 0;
            const name_len_r = try int.decode(buf[pos..], 3);
            pos += name_len_r.consumed;

            // Compare against the remaining input before adding or casting:
            // name_len_r.value is attacker-controlled and may be up to 2^64-1.
            if (name_len_r.value > buf.len - pos) return error.Incomplete;
            const name_len: usize = @intCast(name_len_r.value);
            const name_raw = buf[pos .. pos + name_len];
            pos += name_len;

            const name: []const u8 = if (name_is_huffman) blk: {
                const n = try huffman.decode(name_raw, strings[str_pos..]);
                const s = strings[str_pos .. str_pos + n];
                str_pos += n;
                break :blk s;
            } else name_raw;

            const val = try string.decode(buf[pos..], strings[str_pos..]);
            pos += val.consumed;
            if (val.huffman_decoded) str_pos += val.value.len;

            out_fields[field_count] = .{ .name = name, .value = val.value };
            field_count += 1;
        } else if ((byte & 0x10) != 0) {
            // §4.5.3  Indexed Field Line with Post-Base Index: 0 0 0 1 [4-bit index]
            if (dyn == null) return error.DynamicTableRequired;
            const idx = try int.decode(buf[pos..], 4);
            pos += idx.consumed;
            const entry = try dynEntry(dyn.?, actual_ric, actual_base, idx.value, true);
            out_fields[field_count] = .{ .name = entry.name, .value = entry.value };
            field_count += 1;
        } else {
            // §4.5.5  Literal Field Line with Post-Base Name Reference: 0 0 0 0 N [3-bit index]
            if (dyn == null) return error.DynamicTableRequired;
            const idx = try int.decode(buf[pos..], 3);
            pos += idx.consumed;
            const entry = try dynEntry(dyn.?, actual_ric, actual_base, idx.value, true);

            const val = try string.decode(buf[pos..], strings[str_pos..]);
            pos += val.consumed;
            if (val.huffman_decoded) str_pos += val.value.len;

            out_fields[field_count] = .{ .name = entry.name, .value = val.value };
            field_count += 1;
        }
    }

    return field_count;
}

/// Decode the Required Insert Count from its wire encoding — RFC 9204 §4.5.1.1.
///
/// `max_table_capacity` is the decoder's SETTINGS_QPACK_MAX_TABLE_CAPACITY and
/// `total_inserts` the number of entries inserted into its dynamic table so
/// far. Returns error.InvalidInput for encodings the RFC defines as errors.
/// The result may exceed `total_inserts` (up to `total_inserts + MaxEntries`),
/// meaning the stream is blocked.
pub fn decodeRequiredInsertCount(
    encoded: u64,
    max_table_capacity: usize,
    total_inserts: u64,
) error{InvalidInput}!u64 {
    if (encoded == 0) return 0;

    const max_entries: u64 = @as(u64, max_table_capacity) / 32;
    const full_range: u64 = 2 * max_entries;
    if (encoded > full_range) return error.InvalidInput;

    const max_value = std.math.add(u64, total_inserts, max_entries) catch
        return error.InvalidInput;
    // Largest value ≤ max_value that is 0 mod full_range.
    const max_wrapped = max_value / full_range * full_range;
    var ric = std.math.add(u64, max_wrapped, encoded - 1) catch
        return error.InvalidInput;

    // If ric exceeds max_value, the encoder's value wrapped one fewer time.
    if (ric > max_value) {
        if (ric <= full_range) return error.InvalidInput;
        ric -= full_range;
    }

    // A Required Insert Count of 0 must be encoded as 0.
    if (ric == 0) return error.InvalidInput;
    return ric;
}

/// Look up a dynamic table reference. The absolute index must be below the
/// Required Insert Count (§2.2.3) and must not have been evicted.
fn dynEntry(
    dyn: *const DynamicTable,
    required_insert_count: u64,
    base: u64,
    idx: u64,
    post_base: bool,
) DecodeError!@import("dynamic_table.zig").Entry {
    const absolute = dynAbsolute(base, idx, post_base) orelse return error.InvalidInput;
    if (absolute >= required_insert_count) return error.InvalidInput;
    return dyn.get(absolute) orelse error.InvalidInput;
}

/// Convert a relative or post-base index to an absolute dynamic table index.
/// Returns null if the resulting index would underflow.
inline fn dynAbsolute(base: u64, idx: u64, post_base: bool) ?u64 {
    if (post_base) {
        return base +| idx;
    } else {
        // relative: absolute = base - 1 - idx
        if (idx >= base) return null;
        return base - 1 - idx;
    }
}

// ----------------------------------------------------------------------------
// Tests
// ----------------------------------------------------------------------------

test "decode: indexed field line (static)" {
    // [0x00, 0x00, 0xd1] → :method GET (static index 17)
    const buf = [_]u8{ 0x00, 0x00, 0xd1 };
    var fields: [8]Field = undefined;
    var strings: [256]u8 = undefined;
    const n = try decode(&buf, &fields, &strings, null);
    try std.testing.expectEqual(@as(usize, 1), n);
    try std.testing.expectEqualStrings(":method", fields[0].name);
    try std.testing.expectEqualStrings("GET", fields[0].value);
}

test "decode: indexed at index > 62 (multi-byte)" {
    // :status 500 = static index 71 → [0xff, 0x08] with T=1
    const buf = [_]u8{ 0x00, 0x00, 0xff, 0x08 };
    var fields: [8]Field = undefined;
    var strings: [256]u8 = undefined;
    const n = try decode(&buf, &fields, &strings, null);
    try std.testing.expectEqual(@as(usize, 1), n);
    try std.testing.expectEqualStrings(":status", fields[0].name);
    try std.testing.expectEqualStrings("500", fields[0].value);
}

test "decode: dynamic table reference without table returns error" {
    // T=0 indexed (dynamic) with no dyn provided → DynamicTableRequired
    const buf = [_]u8{ 0x01, 0x00, 0x80 }; // RIC=1, base=0, indexed T=0 idx=0
    var fields: [8]Field = undefined;
    var strings: [256]u8 = undefined;
    try std.testing.expectError(
        error.DynamicTableRequired,
        decode(&buf, &fields, &strings, null),
    );
}

test "decode: blocked stream" {
    // RIC=5 but only 3 entries inserted so far → BlockedStream.
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var dyn = DynamicTable.init(&data, &slots, 512);
    try dyn.setCapacity(512);
    for (0..3) |i| {
        var n: [4]u8 = undefined;
        const name = std.fmt.bufPrint(&n, "h{d}", .{i}) catch unreachable;
        try dyn.insert(name, "v");
    }
    // MaxEntries = 512/32 = 16, FullRange = 32: RIC 5 encodes as 5 mod 32 + 1 = 6.
    const buf = [_]u8{ 0x06, 0x00 }; // RIC=5, base_delta=0, no field lines
    var fields: [8]Field = undefined;
    var strings: [256]u8 = undefined;
    try std.testing.expectError(
        error.BlockedStream,
        decode(&buf, &fields, &strings, &dyn),
    );
}

test "decode: empty header block" {
    const buf = [_]u8{ 0x00, 0x00 };
    var fields: [8]Field = undefined;
    var strings: [256]u8 = undefined;
    const n = try decode(&buf, &fields, &strings, null);
    try std.testing.expectEqual(@as(usize, 0), n);
}

test "decode: incomplete input" {
    const buf = [_]u8{0x00}; // only RIC byte, no Base byte
    var fields: [8]Field = undefined;
    var strings: [256]u8 = undefined;
    try std.testing.expectError(error.Incomplete, decode(&buf, &fields, &strings, null));
}

test "encode/decode round-trip: static-only" {
    const encoder = @import("encoder.zig");

    const in_fields = [_]Field{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/hello" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = "x-request-id", .value = "42" },
    };

    var enc_buf: [512]u8 = undefined;
    const enc_n = try encoder.encode(&in_fields, &enc_buf, null);

    var out_fields: [16]Field = undefined;
    var strings: [512]u8 = undefined;
    const dec_n = try decode(enc_buf[0..enc_n], &out_fields, &strings, null);

    try std.testing.expectEqual(@as(usize, in_fields.len), dec_n);
    for (in_fields, out_fields[0..dec_n]) |expected, got| {
        try std.testing.expectEqualStrings(expected.name, got.name);
        try std.testing.expectEqualStrings(expected.value, got.value);
    }
}

test "round-trip: exact static table matches" {
    const encoder = @import("encoder.zig");
    const in_fields = [_]Field{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":status", .value = "200" },
        .{ .name = "cache-control", .value = "no-cache" },
        .{ .name = "content-encoding", .value = "gzip" },
    };

    var enc_buf: [256]u8 = undefined;
    const enc_n = try encoder.encode(&in_fields, &enc_buf, null);

    var out_fields: [16]Field = undefined;
    var strings: [256]u8 = undefined;
    const dec_n = try decode(enc_buf[0..enc_n], &out_fields, &strings, null);

    try std.testing.expectEqual(@as(usize, in_fields.len), dec_n);
    for (in_fields, out_fields[0..dec_n]) |expected, got| {
        try std.testing.expectEqualStrings(expected.name, got.name);
        try std.testing.expectEqualStrings(expected.value, got.value);
    }
}

test "encode/decode round-trip: dynamic table entries" {
    const encoder = @import("encoder.zig");

    var data: [4096]u8 = undefined;
    var slots: [128]DynamicTable.Slot = undefined;
    var dyn = DynamicTable.init(&data, &slots, 4096);
    try dyn.setCapacity(4096);

    try dyn.insert("x-request-id", "abc-123");
    try dyn.insert("x-trace-id", "xyz-789");

    const in_fields = [_]Field{
        .{ .name = ":method", .value = "GET" }, // static indexed
        .{ .name = "x-request-id", .value = "abc-123" }, // dynamic indexed (exact)
        .{ .name = "x-trace-id", .value = "new-val" }, // dynamic name-ref
        .{ .name = "x-new", .value = "hello" }, // literal name
    };

    var enc_buf: [512]u8 = undefined;
    const enc_n = try encoder.encode(&in_fields, &enc_buf, &dyn);

    var out_fields: [16]Field = undefined;
    var strings: [512]u8 = undefined;
    const dec_n = try decode(enc_buf[0..enc_n], &out_fields, &strings, &dyn);

    try std.testing.expectEqual(@as(usize, in_fields.len), dec_n);
    for (in_fields, out_fields[0..dec_n]) |expected, got| {
        try std.testing.expectEqualStrings(expected.name, got.name);
        try std.testing.expectEqualStrings(expected.value, got.value);
    }
}

// ---- Regression tests: attacker-controlled integers (#2) ------------------

test "decode: value length near 2^64 returns Incomplete (#2 PoC)" {
    // HEADERS block: RIC=0, Base=0, literal with static name ref (:path),
    // value length ≈ 2^64. Panicked with "integer overflow" in string.zig.
    const buf = [_]u8{ 0x00, 0x00, 0x51, 0x7f, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 };
    var fields: [8]Field = undefined;
    var strings: [256]u8 = undefined;
    try std.testing.expectError(error.Incomplete, decode(&buf, &fields, &strings, null));
}

test "decode: literal name length 2^64-1 returns Incomplete (#2)" {
    // Literal Field Line with Literal Name, H=0, name length 2^64-1.
    // pos + name_len overflowed.
    var buf: [16]u8 = undefined;
    buf[0] = 0x00;
    buf[1] = 0x00;
    const n = try int.encode(buf[2..], 3, std.math.maxInt(u64));
    buf[2] |= 0x20;
    var fields: [8]Field = undefined;
    var strings: [256]u8 = undefined;
    try std.testing.expectError(error.Incomplete, decode(buf[0 .. 2 + n], &fields, &strings, null));
}

test "decode: relative dynamic index 2^64-1 returns InvalidInput (#2)" {
    // Indexed Field Line, T=0, relative index 2^64-1. idx + 1 overflowed in dynAbsolute.
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var dyn = DynamicTable.init(&data, &slots, 512);
    try dyn.setCapacity(512);

    var buf: [16]u8 = undefined;
    buf[0] = 0x00; // RIC = 0
    buf[1] = 0x00; // S=0, Delta Base = 0
    const n = try int.encode(buf[2..], 6, std.math.maxInt(u64));
    buf[2] |= 0x80; // 1 T=0
    var fields: [8]Field = undefined;
    var strings: [256]u8 = undefined;
    try std.testing.expectError(error.InvalidInput, decode(buf[0 .. 2 + n], &fields, &strings, &dyn));

    // Same for a Literal Field Line with (dynamic) Name Reference.
    const m = try int.encode(buf[2..], 4, std.math.maxInt(u64));
    buf[2] |= 0x40; // 0 1 N=0 T=0
    try std.testing.expectError(error.InvalidInput, decode(buf[0 .. 2 + m], &fields, &strings, &dyn));
}

test "decode: Delta Base 2^64-1 returns InvalidInput (#2)" {
    // RIC=1 with S=0 and Delta Base 2^64-1: RIC + Delta Base overflowed.
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var dyn = DynamicTable.init(&data, &slots, 512);
    try dyn.setCapacity(512);
    try dyn.insert("a", "b");

    var buf: [16]u8 = undefined;
    buf[0] = 0x02; // RIC = 1: 1 mod (2 * 512/32) + 1
    const n = try int.encode(buf[1..], 7, std.math.maxInt(u64)); // S=0
    var fields: [8]Field = undefined;
    var strings: [256]u8 = undefined;
    try std.testing.expectError(error.InvalidInput, decode(buf[0 .. 1 + n], &fields, &strings, &dyn));
}

// ---- Regression tests: Required Insert Count and references (#7) ---------

/// Decoder-side dynamic table as in RFC 9204 Appendix B: max capacity 220,
/// so MaxEntries = 6 and FullRange = 12.
const TestTable = struct {
    data: [256]u8 = undefined,
    slots: [16]DynamicTable.Slot = undefined,
    table: DynamicTable = undefined,

    fn init(self: *TestTable) *DynamicTable {
        self.table = DynamicTable.init(&self.data, &self.slots, 220);
        self.table.setCapacity(220) catch unreachable;
        return &self.table;
    }
};

test "decode: RFC 9204 B.2 post-base references (#7)" {
    var tt: TestTable = .{};
    const dyn = tt.init();
    try dyn.insert(":authority", "www.example.com");
    try dyn.insert(":path", "/sample/path");

    // Required Insert Count = 2 (encoded 3), Base = 0, two post-base indices.
    const buf = [_]u8{ 0x03, 0x81, 0x10, 0x11 };
    var fields: [8]Field = undefined;
    var strings: [256]u8 = undefined;
    const n = try decode(&buf, &fields, &strings, dyn);
    try std.testing.expectEqual(@as(usize, 2), n);
    try std.testing.expectEqualStrings(":authority", fields[0].name);
    try std.testing.expectEqualStrings("www.example.com", fields[0].value);
    try std.testing.expectEqualStrings(":path", fields[1].name);
    try std.testing.expectEqualStrings("/sample/path", fields[1].value);
}

test "decode: RFC 9204 B.4 relative references (#7)" {
    var tt: TestTable = .{};
    const dyn = tt.init();
    try dyn.insert(":authority", "www.example.com");
    try dyn.insert(":path", "/sample/path");
    try dyn.insert("custom-key", "custom-value");
    try dyn.insert(":authority", "www.example.com"); // Duplicate of entry 0

    // Required Insert Count = 4 (encoded 5), Base = 4.
    const buf = [_]u8{ 0x05, 0x00, 0x80, 0xc1, 0x81 };
    var fields: [8]Field = undefined;
    var strings: [256]u8 = undefined;
    const n = try decode(&buf, &fields, &strings, dyn);
    try std.testing.expectEqual(@as(usize, 3), n);
    try std.testing.expectEqualStrings(":authority", fields[0].name);
    try std.testing.expectEqualStrings("www.example.com", fields[0].value);
    try std.testing.expectEqualStrings(":path", fields[1].name);
    try std.testing.expectEqualStrings("/", fields[1].value);
    try std.testing.expectEqualStrings("custom-key", fields[2].name);
    try std.testing.expectEqualStrings("custom-value", fields[2].value);
}

test "decode: Required Insert Count wraps around FullRange (#7)" {
    var tt: TestTable = .{};
    const dyn = tt.init();
    var names: [20][4]u8 = undefined;
    for (0..20) |i| try dyn.insert(try std.fmt.bufPrint(&names[i], "h{d}", .{i}), "v");

    // RIC = 20 encodes as 20 mod 12 + 1 = 9. Base = 20; relative index 0 is
    // absolute index 19, the newest entry.
    const buf = [_]u8{ 0x09, 0x00, 0x80 };
    var fields: [8]Field = undefined;
    var strings: [256]u8 = undefined;
    const n = try decode(&buf, &fields, &strings, dyn);
    try std.testing.expectEqual(@as(usize, 1), n);
    try std.testing.expectEqualStrings("h19", fields[0].name);
}

test "decode: Required Insert Count above the insert count blocks the stream (#7)" {
    var tt: TestTable = .{};
    const dyn = tt.init();
    var fields: [8]Field = undefined;
    var strings: [256]u8 = undefined;

    // Empty table, RIC = 1 (encoded 2): the HEADERS frame arrived before the
    // encoder stream insert. That is a blocked stream, not an error.
    try std.testing.expectError(
        error.BlockedStream,
        decode(&[_]u8{ 0x02, 0x00, 0x80 }, &fields, &strings, dyn),
    );

    // RIC up to TotalNumberOfInserts + MaxEntries (0 + 6) is still blocked.
    try std.testing.expectError(
        error.BlockedStream,
        decode(&[_]u8{ 0x07, 0x00 }, &fields, &strings, dyn),
    );

    // After 20 inserts, encoded 1 means RIC = 24 (a multiple of FullRange):
    // ahead of the 20 inserts, so blocked.
    var names: [20][4]u8 = undefined;
    for (0..20) |i| try dyn.insert(try std.fmt.bufPrint(&names[i], "h{d}", .{i}), "v");
    try std.testing.expectError(
        error.BlockedStream,
        decode(&[_]u8{ 0x01, 0x00 }, &fields, &strings, dyn),
    );
}

test "decode: invalid Required Insert Count encodings are rejected (#7)" {
    var tt: TestTable = .{};
    const dyn = tt.init();
    try dyn.insert("a", "1");
    try dyn.insert("b", "2");
    var fields: [8]Field = undefined;
    var strings: [256]u8 = undefined;

    // EncodedInsertCount > FullRange (12).
    try std.testing.expectError(
        error.InvalidInput,
        decode(&[_]u8{ 0x0d, 0x00 }, &fields, &strings, dyn),
    );
    // Encoded 1 with 2 inserts unwraps to ReqInsertCount 0, which must be
    // encoded as 0.
    try std.testing.expectError(
        error.InvalidInput,
        decode(&[_]u8{ 0x01, 0x00 }, &fields, &strings, dyn),
    );
    // RIC larger than TotalNumberOfInserts + MaxEntries (2 + 6): encoded 10
    // unwraps to 9.
    try std.testing.expectError(
        error.InvalidInput,
        decode(&[_]u8{ 0x0a, 0x00 }, &fields, &strings, dyn),
    );
}

test "decode: dynamic references at or above the Required Insert Count are rejected (#7)" {
    var tt: TestTable = .{};
    const dyn = tt.init();
    try dyn.insert("a", "1");
    try dyn.insert("b", "2");
    try dyn.insert("c", "3");
    try dyn.insert("d", "4");
    var fields: [8]Field = undefined;
    var strings: [256]u8 = undefined;

    // RIC = 1 (encoded 2). Every representation below names absolute index
    // ≥ 1, which exists in the table but is not covered by the RIC.
    const cases = [_][]const u8{
        // S=0, Delta Base 0 → Base 1. Indexed Field Line With Post-Base Index 0.
        &.{ 0x02, 0x00, 0x10 },
        // Literal Field Line With Post-Base Name Reference 0.
        &.{ 0x02, 0x00, 0x00, 0x01, 'x' },
        // S=0, Delta Base 2 → Base 3. Indexed Field Line, relative index 0 → 2.
        &.{ 0x02, 0x02, 0x80 },
        // Literal Field Line With Name Reference, relative index 0 → 2.
        &.{ 0x02, 0x02, 0x40, 0x01, 'x' },
    };
    for (cases) |buf| {
        try std.testing.expectError(error.InvalidInput, decode(buf, &fields, &strings, dyn));
    }
}

test "decodeRequiredInsertCount inverts encodeRequiredInsertCount (#7)" {
    const encoder = @import("encoder.zig");
    // For every insert count, every RIC in the window the decoder can
    // disambiguate — (TotalInserts + MaxEntries - FullRange,
    // TotalInserts + MaxEntries] — must survive a round trip.
    const capacity = 220; // MaxEntries 6, FullRange 12
    const max_entries = capacity / 32;
    for (0..60) |total| {
        const hi = total + max_entries;
        var ric: u64 = if (hi >= 2 * max_entries) hi - 2 * max_entries + 1 else 1;
        while (ric <= hi) : (ric += 1) {
            const enc = try encoder.encodeRequiredInsertCount(ric, capacity);
            try std.testing.expectEqual(ric, try decodeRequiredInsertCount(enc, capacity, total));
        }
    }
    // A zero-capacity table can't be referenced at all.
    try std.testing.expectError(error.InvalidInput, decodeRequiredInsertCount(1, 0, 0));
}

// ---- Regression tests: QPACK and header-limit cleanups (#31) --------------

test "decode: more field lines than out_fields returns TooManyFields (#31)" {
    // Three static indexed field lines (:method GET), room for two.
    const buf = [_]u8{ 0x00, 0x00, 0xd1, 0xd1, 0xd1 };
    var fields: [2]Field = undefined;
    var strings: [256]u8 = undefined;
    try std.testing.expectError(error.TooManyFields, decode(&buf, &fields, &strings, null));

    // Exactly as many field lines as fit still decodes.
    try std.testing.expectEqual(@as(usize, 2), try decode(buf[0..4], &fields, &strings, null));
}

test "decode: string scratch overflow stays BufferTooSmall (#31)" {
    // Literal with static name ref (:path) and a Huffman-coded value that
    // decodes to 24 bytes; a 4-byte scratch buffer can't hold it.
    var buf: [64]u8 = undefined;
    const encoder = @import("encoder.zig");
    const n = try encoder.encode(&.{.{ .name = ":path", .value = "/hello-world-hello-world" }}, &buf, null);
    var fields: [8]Field = undefined;
    var strings: [4]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, decode(buf[0..n], &fields, &strings, null));
}
