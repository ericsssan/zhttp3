// QPACK encoder stream — RFC 9204 §4.3
//
// Processes encoder stream instructions sent by the peer's QPACK encoder,
// updating the local (decoder-side) copy of the dynamic table.
//
// Instruction formats (first byte determines type):
//   §4.3.1  Insert With Name Reference  — bit7=1:  1 T [6-bit index] + value
//   §4.3.2  Insert With Literal Name    — bit7=0, bit6=1:  01 H [5-bit len] + name + value
//   §4.3.3  Set Dynamic Table Capacity  — bit7=0, bit6=0, bit5=1:  001 [5-bit capacity]

const std = @import("std");
const static_table = @import("static_table.zig");
const int = @import("int.zig");
const huffman = @import("huffman.zig");
const string = @import("string.zig");
const DynamicTable = @import("dynamic_table.zig").DynamicTable;

pub const Error = error{
    /// Input is truncated.
    Incomplete,
    /// Integer overflow in a length or index field.
    Overflow,
    /// Invalid Huffman code.
    InvalidCode,
    /// EOS symbol in a string value.
    EosInValue,
    /// Scratch buffer too small for Huffman-decoded strings.
    BufferTooSmall,
    /// Name reference index out of range.
    InvalidIndex,
    /// Dynamic table operation failed (entry too large or capacity exceeded).
    TableError,
    /// A name or value string declares a length larger than the dynamic
    /// table capacity, so the entry could never fit. Rejected from the length
    /// prefix, before the string is buffered (RFC 9204 §4.3.1, §4.3.2;
    /// QPACK_ENCODER_STREAM_ERROR, 0x0201: not mapped here; the caller closes
    /// the connection with it).
    StringTooLarge,
};

/// Reject a string literal at `src` (8-bit-prefix form, H bit + 7-bit length)
/// whose declared length exceeds `capacity`. Needs only the length prefix.
fn checkStringLen(src: []const u8, capacity: usize) Error!void {
    if (src.len == 0) return error.Incomplete;
    const hdr = try int.decode(src, 7);
    if (hdr.value > capacity) return error.StringTooLarge;
}

/// Process one encoder stream instruction from `buf`.
///
/// `table`   – the decoder's copy of the dynamic table to update.
/// `scratch` – temporary buffer for Huffman-decoded name/value strings and
///             for copies of referenced dynamic-table names during insertion
///             (must be ≥ table.capacity bytes).
///
/// Returns the number of bytes consumed from `buf`.
pub fn processInstruction(
    buf: []const u8,
    table: *DynamicTable,
    scratch: []u8,
) Error!usize {
    if (buf.len == 0) return error.Incomplete;

    if ((buf[0] & 0x80) != 0) {
        return insertWithNameRef(buf, table, scratch);
    } else if ((buf[0] & 0x40) != 0) {
        return insertWithLiteralName(buf, table, scratch);
    } else {
        return setCapacity(buf, table);
    }
}

// §4.3.1  Insert With Name Reference
//   1 T [6-bit name index] + value string (8-bit prefix)
//   T=1: static table name  T=0: dynamic table name (relative index)
fn insertWithNameRef(buf: []const u8, table: *DynamicTable, scratch: []u8) Error!usize {
    const t_bit = (buf[0] >> 6) & 1;
    const name_idx = try int.decode(buf, 6);
    var pos = name_idx.consumed;

    // Bytes of `scratch` holding a copy of a dynamic-table name (see below).
    var name_copy_len: usize = 0;

    const name: []const u8 = if (t_bit == 1) blk: {
        // The static table has 99 entries; anything that does not fit in a
        // u7 is out of range too, and get() returns null for 99..127.
        const static_idx = std.math.cast(u7, name_idx.value) orelse
            return error.InvalidIndex;
        const entry = static_table.get(static_idx) orelse
            return error.InvalidIndex;
        break :blk entry.name;
    } else blk: {
        // Relative index into current dynamic table (0 = most recent).
        if (name_idx.value >= table.insert_count) return error.InvalidIndex;
        const abs = table.insert_count - 1 - name_idx.value;
        const entry = table.get(abs) orelse return error.InvalidIndex;
        // entry.name points into the table's own storage. Inserting may evict
        // entries and compact that storage — possibly evicting this very entry
        // — so copy the name out first (RFC 9204 §3.2.2).
        if (entry.name.len > scratch.len) return error.BufferTooSmall;
        @memcpy(scratch[0..entry.name.len], entry.name);
        name_copy_len = entry.name.len;
        break :blk scratch[0..entry.name.len];
    };

    if (pos >= buf.len) return error.Incomplete;
    try checkStringLen(buf[pos..], table.capacity);
    const val = try string.decode(buf[pos..], scratch[name_copy_len..]);
    pos += val.consumed;

    table.insert(name, val.value) catch return error.TableError;
    return pos;
}

// §4.3.2  Insert With Literal Name
//   01 H [5-bit name length] + name bytes + value string (8-bit prefix)
//   H=1: name is Huffman-encoded
fn insertWithLiteralName(buf: []const u8, table: *DynamicTable, scratch: []u8) Error!usize {
    const h_bit = (buf[0] >> 5) & 1;
    const name_len_r = try int.decode(buf, 5);
    var pos = name_len_r.consumed;
    if (name_len_r.value > table.capacity) return error.StringTooLarge;

    // Compare against the remaining input before adding or casting:
    // name_len_r.value is attacker-controlled and may be up to 2^64-1.
    if (name_len_r.value > buf.len - pos) return error.Incomplete;
    const name_raw_len: usize = @intCast(name_len_r.value);
    const name_raw = buf[pos .. pos + name_raw_len];
    pos += name_raw_len;

    var str_pos: usize = 0;
    const name: []const u8 = if (h_bit == 1) blk: {
        const n = try huffman.decode(name_raw, scratch[str_pos..]);
        const s = scratch[str_pos .. str_pos + n];
        str_pos += n;
        break :blk s;
    } else name_raw;

    if (pos >= buf.len) return error.Incomplete;
    try checkStringLen(buf[pos..], table.capacity);
    const val = try string.decode(buf[pos..], scratch[str_pos..]);
    pos += val.consumed;

    table.insert(name, val.value) catch return error.TableError;
    return pos;
}

// §4.3.3  Set Dynamic Table Capacity
//   001 [5-bit capacity]
fn setCapacity(buf: []const u8, table: *DynamicTable) Error!usize {
    if ((buf[0] & 0x20) == 0) return error.Incomplete; // not 001xxxxx → malformed
    const cap = try int.decode(buf, 5);
    const new_capacity = std.math.cast(usize, cap.value) orelse return error.TableError;
    table.setCapacity(new_capacity) catch return error.TableError;
    return cap.consumed;
}

// ----------------------------------------------------------------------------
// Tests
// ----------------------------------------------------------------------------

test "processInstruction: set capacity" {
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 512);
    var scratch: [512]u8 = undefined;

    // 001 [5-bit 256] → 0b0010_0000 | (256 encoded)
    // 256 >= 31 → first byte = 0x3f (001 11111), then 256-31 = 225 = 0xe1
    const buf = [_]u8{ 0x3f, 0xe1, 0x01 };
    const consumed = try processInstruction(&buf, &t, &scratch);
    try std.testing.expectEqual(@as(usize, 3), consumed);
    try std.testing.expectEqual(@as(usize, 256), t.capacity);
}

test "processInstruction: insert with static name reference" {
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 512);
    var scratch: [512]u8 = undefined;

    // §4.3.1  T=1, name index=1 (:path), value "/"
    // First byte: 1 1 [6-bit 1] = 0b1100_0001 = 0xc1
    // Value: not Huffman, length=1, byte='/' = 0x01 0x2f
    const buf = [_]u8{ 0xc1, 0x01, 0x2f };
    const consumed = try processInstruction(&buf, &t, &scratch);
    try std.testing.expectEqual(@as(usize, 3), consumed);
    try std.testing.expectEqual(@as(u64, 1), t.insert_count);
    const e = t.get(0).?;
    try std.testing.expectEqualStrings(":path", e.name);
    try std.testing.expectEqualStrings("/", e.value);
}

test "processInstruction: insert with literal name" {
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 512);
    var scratch: [512]u8 = undefined;

    // §4.3.2  H=0, name="x-foo" (5 bytes), value="bar" (3 bytes)
    // First byte: 01 0 [5-bit 5] = 0b0100_0101 = 0x45
    // name bytes: 'x' 'f' 'o' 'o'... wait, "x-foo" = 5 bytes
    // Value: not Huffman, length=3 = 0x03 0x62 0x61 0x72
    const buf = [_]u8{
        0x45, // 01 H=0 len=5
        'x',
        '-',
        'f',
        'o',
        'o',
        0x03,
        'b',
        'a',
        'r',
    };
    const consumed = try processInstruction(&buf, &t, &scratch);
    try std.testing.expectEqual(@as(usize, buf.len), consumed);
    try std.testing.expectEqual(@as(u64, 1), t.insert_count);
    const e = t.get(0).?;
    try std.testing.expectEqualStrings("x-foo", e.name);
    try std.testing.expectEqualStrings("bar", e.value);
}

test "processInstruction: insert with dynamic name reference" {
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 512);
    var scratch: [512]u8 = undefined;

    // First insert "my-header: first" manually
    try t.insert("my-header", "first");

    // Now insert with dynamic name reference (T=0, relative index=0 = "my-header")
    // value = "second"
    // First byte: 1 0 [6-bit 0] = 0b1000_0000 = 0x80
    // Value: not Huffman, length=6
    const buf = [_]u8{ 0x80, 0x06, 's', 'e', 'c', 'o', 'n', 'd' };
    const consumed = try processInstruction(&buf, &t, &scratch);
    try std.testing.expectEqual(@as(usize, buf.len), consumed);
    try std.testing.expectEqual(@as(u64, 2), t.insert_count);
    const e = t.get(1).?;
    try std.testing.expectEqualStrings("my-header", e.name);
    try std.testing.expectEqualStrings("second", e.value);
}

// ---- Regression tests: attacker-controlled integers (#2) ------------------

test "processInstruction: static name index beyond u7 returns InvalidIndex (#2)" {
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 512);
    var scratch: [512]u8 = undefined;

    // Insert With Name Reference, T=1, static index 63 + 127 = 190.
    try std.testing.expectError(
        error.InvalidIndex,
        processInstruction(&[_]u8{ 0xff, 0x7f, 0x00 }, &t, &scratch),
    );
}

test "processInstruction: static name index in 99..127 returns InvalidIndex (#2)" {
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 512);
    var scratch: [512]u8 = undefined;

    // T=1, static index 63 + 36 = 99 (one past the last static entry).
    try std.testing.expectError(
        error.InvalidIndex,
        processInstruction(&[_]u8{ 0xff, 0x24, 0x00 }, &t, &scratch),
    );
}

test "processInstruction: static name index 2^64-1 returns InvalidIndex (#2)" {
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 512);
    var scratch: [512]u8 = undefined;

    var buf: [16]u8 = undefined;
    const n = try int.encode(&buf, 6, std.math.maxInt(u64));
    buf[0] |= 0xc0; // 1 T=1
    buf[n] = 0x00; // empty value
    try std.testing.expectError(error.InvalidIndex, processInstruction(buf[0 .. n + 1], &t, &scratch));
}

test "processInstruction: literal name length 2^64-1 returns StringTooLarge (#2, #5)" {
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 512);
    var scratch: [512]u8 = undefined;

    // Insert With Literal Name, H=0, name length 2^64-1: pos + name_raw_len overflowed.
    var buf: [16]u8 = undefined;
    const n = try int.encode(&buf, 5, std.math.maxInt(u64));
    buf[0] |= 0x40;
    try std.testing.expectError(error.StringTooLarge, processInstruction(buf[0..n], &t, &scratch));
}

test "processInstruction: capacity 2^64-1 returns TableError (#2)" {
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 512);
    var scratch: [512]u8 = undefined;

    // Set Dynamic Table Capacity with a value that does not fit in usize on
    // 32-bit targets and exceeds max_capacity everywhere.
    var buf: [16]u8 = undefined;
    const n = try int.encode(&buf, 5, std.math.maxInt(u64));
    buf[0] |= 0x20;
    try std.testing.expectError(error.TableError, processInstruction(buf[0..n], &t, &scratch));
}

// ---- Regression tests: name reference vs. eviction (#3) -------------------

test "processInstruction: dynamic name ref to an entry that is evicted by the insert (#3)" {
    var data: [100]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 100);
    var scratch: [100]u8 = undefined;

    try t.insert("aaaa", "");
    try t.insert("bbbb", "");
    // Insert With Name Reference, T=0, relative index 1 (→ "aaaa"), empty value.
    // Making room evicts "aaaa" itself, so its bytes are overwritten.
    _ = try processInstruction(&[_]u8{ 0x81, 0x00 }, &t, &scratch);

    try std.testing.expectEqual(@as(u64, 3), t.insert_count);
    try std.testing.expect(t.get(0) == null);
    try std.testing.expectEqualStrings("bbbb", t.get(1).?.name);
    try std.testing.expectEqualStrings("aaaa", t.get(2).?.name);
    try std.testing.expectEqualStrings("", t.get(2).?.value);
}

test "processInstruction: dynamic name ref to an entry that moves during eviction (#3)" {
    var data: [100]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 100);
    var scratch: [100]u8 = undefined;

    try t.insert("aaaa", "");
    try t.insert("bbbb", "");
    // Insert With Name Reference, T=0, relative index 0 (→ "bbbb"), value "x".
    // Evicting "aaaa" compacts the buffer and moves "bbbb" to offset 0. The
    // stale name slice used to alias the destination of the new entry.
    _ = try processInstruction(&[_]u8{ 0x80, 0x01, 'x' }, &t, &scratch);

    try std.testing.expectEqual(@as(u64, 3), t.insert_count);
    try std.testing.expectEqualStrings("bbbb", t.get(1).?.name);
    try std.testing.expectEqualStrings("", t.get(1).?.value);
    try std.testing.expectEqualStrings("bbbb", t.get(2).?.name);
    try std.testing.expectEqualStrings("x", t.get(2).?.value);
}

test "processInstruction: dynamic name ref with Huffman value and eviction (#3)" {
    var data: [128]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 128);
    var scratch: [128]u8 = undefined;

    try t.insert("x-first-header", "v1");
    try t.insert("x-second-header", "v2");
    // T=0, relative index 1 (→ "x-first-header"), Huffman value "www.example.com".
    // The referenced entry is evicted; the name must survive alongside a
    // Huffman-decoded value that also lives in scratch.
    var buf: [32]u8 = undefined;
    buf[0] = 0x81;
    const vlen = try string.encode("www.example.com", buf[1..]);
    _ = try processInstruction(buf[0 .. 1 + vlen], &t, &scratch);

    try std.testing.expectEqualStrings("x-first-header", t.get(2).?.name);
    try std.testing.expectEqualStrings("www.example.com", t.get(2).?.value);
}

// ---- String length limits (#5) ---------------------------------------------

test "processInstruction: value length at capacity is buffered, one over is rejected (#5)" {
    var data: [128]u8 = undefined;
    var slots: [4]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 128);
    var scratch: [128]u8 = undefined;
    // Static name ref :path (index 1), value length 128 = 127 + 1 (0x7f 0x01), no bytes yet.
    try std.testing.expectError(error.Incomplete, processInstruction(&[_]u8{ 0xc1, 0x7f, 0x01 }, &t, &scratch));
    // Value length 129: rejected from the prefix alone.
    try std.testing.expectError(error.StringTooLarge, processInstruction(&[_]u8{ 0xc1, 0x7f, 0x02 }, &t, &scratch));
}

test "processInstruction: literal name longer than capacity is rejected (#5)" {
    var data: [64]u8 = undefined;
    var slots: [4]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 64);
    var scratch: [64]u8 = undefined;
    // 01 H=0 [5-bit len]: 64 = 31 + 33 → 0x5f 0x21; 65 → 0x5f 0x22.
    try std.testing.expectError(error.Incomplete, processInstruction(&[_]u8{ 0x5f, 0x21 }, &t, &scratch));
    try std.testing.expectError(error.StringTooLarge, processInstruction(&[_]u8{ 0x5f, 0x22 }, &t, &scratch));
    // Huge value length after a short literal name.
    const huge = [_]u8{ 0x41, 'x', 0x7f, 0xff, 0xff, 0xff, 0xff, 0x0f };
    try std.testing.expectError(error.StringTooLarge, processInstruction(&huge, &t, &scratch));
}
