// QPACK encoder stream — RFC 9204 §4.3
//
// Processes encoder stream instructions sent by the peer's QPACK encoder,
// updating the local (decoder-side) copy of the dynamic table.
//
// Instruction formats (first byte determines type):
//   §4.3.2  Insert With Name Reference  — bit7=1:  1 T [6-bit index] + value
//   §4.3.3  Insert With Literal Name    — bit7=0, bit6=1:  01 H [5-bit len] + name + value
//   §4.3.1  Set Dynamic Table Capacity  — bit7=0, bit6=0, bit5=1:  001 [5-bit capacity]
//   §4.3.4  Duplicate                   — bit7=0, bit6=0, bit5=0:  000 [5-bit index]

const std = @import("std");
const static_table = @import("static_table.zig");
const int = @import("int.zig");
const huffman = @import("huffman.zig");
const string = @import("string.zig");
const dynamic_table = @import("dynamic_table.zig");
const DynamicTable = dynamic_table.DynamicTable;
const Entry = dynamic_table.Entry;

pub const Error = error{
    /// Input is truncated.
    Incomplete,
    /// Integer overflow in a length or index field.
    Overflow,
    /// Invalid Huffman code.
    InvalidCode,
    /// EOS symbol in a string value.
    EosInValue,
    /// Scratch buffer too small. With a scratch buffer of at least the table
    /// capacity, this means the entry is larger than the capacity.
    BufferTooSmall,
    /// Reference to a static index that does not exist, or to a dynamic entry
    /// that was evicted or never inserted (RFC 9204 §2.2.3, §3.1).
    InvalidIndex,
    /// Set Dynamic Table Capacity above the maximum we advertised in
    /// SETTINGS_QPACK_MAX_TABLE_CAPACITY (RFC 9204 §4.3.1).
    InvalidCapacity,
    /// Inserted entry is larger than the dynamic table capacity (§3.2.2).
    EntryTooLarge,
    /// The table has no free slot for an entry that fits its capacity. This is
    /// a local limit, not a peer error: see `DynamicTable.Error.OutOfSlots`.
    OutOfSlots,
    /// A name or value string declares a length that can only decode to more
    /// bytes than the dynamic table capacity leaves for it, so the entry could
    /// never fit. An entry takes 32 bytes besides its name and value (RFC 9204
    /// §3.2.1).
    /// Rejected from the length prefix, before the string is buffered
    /// (RFC 9204 §3.2.2; QPACK_ENCODER_STREAM_ERROR; see
    /// `connection.encoderStreamAction`).
    StringTooLarge,
};

/// The fewest bytes that a string of `len` bytes on the wire can decode to. An
/// entry's size counts its strings without Huffman coding (RFC 9204 §3.2.1),
/// which can be shorter than the coded form.
fn minDecodedLen(len: u64, huffman_coded: bool) u128 {
    // A Huffman code is at most 30 bits and the padding at most 7 (RFC 7541
    // §5.2, Appendix B), so `len` bytes decode to at least (8 * len - 7) / 30
    // bytes, rounded up.
    return if (huffman_coded) (@as(u128, len) * 8 + 22) / 30 else len;
}

/// Reject a string that cannot decode to `room` bytes or fewer.
fn checkStringLen(len: u64, huffman_coded: bool, room: usize) Error!void {
    if (minDecodedLen(len, huffman_coded) > room) return error.StringTooLarge;
}

/// Check the value string at `src` (8-bit-prefix form, H bit + 7-bit length):
/// its declared length against `room`, then that all of it has arrived.
fn checkValue(src: []const u8, room: usize) Error!void {
    if (src.len == 0) return error.Incomplete;
    const hdr = try int.decode(src, 7);
    try checkStringLen(hdr.value, (src[0] & 0x80) != 0, room);
    if (hdr.value > src.len - hdr.consumed) return error.Incomplete;
}

/// Process one encoder stream instruction from `buf`.
///
/// `table`   – the decoder's copy of the dynamic table to update.
/// `scratch` – temporary buffer for Huffman-decoded name/value strings and
///             for copies of referenced dynamic-table entries during insertion
///             (must be ≥ table.max_capacity bytes).
///
/// Returns the number of bytes consumed from `buf`. `error.Incomplete` means
/// the instruction has not fully arrived, and the table is unchanged: call
/// again with these bytes and the ones that follow.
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
    } else if ((buf[0] & 0x20) != 0) {
        return setCapacity(buf, table);
    } else {
        return duplicate(buf, table, scratch);
    }
}

/// Process every complete instruction in `buf`, in order, with the arguments
/// of `processInstruction`.
///
/// Returns the number of bytes consumed. Drop those, and pass the rest again
/// with the bytes that follow them.
///
/// Use a buffer of at least 4 * table.max_capacity + 32 bytes: every
/// instruction then succeeds or fails within it. A Huffman-coded string can be
/// up to 3.75 times its decoded length. With a smaller buffer than an
/// instruction needs, this returns 0 with the buffer full and no error; close
/// the connection then.
///
/// Any error is a connection error; close as `connection.encoderStreamAction`
/// says. Instructions before the failing one have been applied, so the table
/// and `buf` must not be used again.
pub fn processBytes(
    buf: []const u8,
    table: *DynamicTable,
    scratch: []u8,
) Error!usize {
    var pos: usize = 0;
    while (pos < buf.len) {
        pos += processInstruction(buf[pos..], table, scratch) catch |err| switch (err) {
            error.Incomplete => break,
            else => return err,
        };
    }
    return pos;
}

/// Insert an entry whose name and value do not point into the table.
fn insert(table: *DynamicTable, name: []const u8, value: []const u8) Error!void {
    table.insert(name, value) catch |err| switch (err) {
        error.TableFull => return error.EntryTooLarge,
        error.OutOfSlots => return error.OutOfSlots,
        error.InvalidCapacity => unreachable, // insert does not set the capacity
    };
}

/// The dynamic entry at `relative` to the insert count, 0 being the newest
/// (RFC 9204 §3.2.5).
fn referencedEntry(table: *const DynamicTable, relative: u64) Error!Entry {
    if (relative >= table.insert_count) return error.InvalidIndex;
    return table.get(table.insert_count - 1 - relative) orelse error.InvalidIndex;
}

// §4.3.2  Insert With Name Reference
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
        const entry = try referencedEntry(table, name_idx.value);
        // entry.name points into the table's own storage. Inserting may evict
        // entries and compact that storage — possibly evicting this very entry
        // — so copy the name out first (RFC 9204 §3.2.2).
        if (entry.name.len > scratch.len) return error.BufferTooSmall;
        @memcpy(scratch[0..entry.name.len], entry.name);
        name_copy_len = entry.name.len;
        break :blk scratch[0..entry.name.len];
    };

    try checkValue(buf[pos..], table.capacity -| 32 -| name.len);
    const val = try string.decode(buf[pos..], scratch[name_copy_len..]);
    pos += val.consumed;

    try insert(table, name, val.value);
    return pos;
}

// §4.3.3  Insert With Literal Name
//   01 H [5-bit name length] + name bytes + value string (8-bit prefix)
//   H=1: name is Huffman-encoded
fn insertWithLiteralName(buf: []const u8, table: *DynamicTable, scratch: []u8) Error!usize {
    const h_bit = (buf[0] >> 5) & 1;
    const name_len_r = try int.decode(buf, 5);
    var pos = name_len_r.consumed;
    // What the capacity leaves for the name and value together.
    const room = table.capacity -| 32;
    try checkStringLen(name_len_r.value, h_bit == 1, room);

    // Compare against the remaining input before adding or casting:
    // name_len_r.value is attacker-controlled and may be up to 2^64-1.
    if (name_len_r.value > buf.len - pos) return error.Incomplete;
    const name_raw_len: usize = @intCast(name_len_r.value);
    const name_raw = buf[pos .. pos + name_raw_len];
    pos += name_raw_len;

    // Wait for the whole value before decoding the name, so that it is decoded
    // once. A Huffman name counts here at its shortest decoded length; insert()
    // checks the exact size. `room` passed checkStringLen, so this fits.
    const name_min: usize = @intCast(minDecodedLen(name_len_r.value, h_bit == 1));
    try checkValue(buf[pos..], room - name_min);

    var str_pos: usize = 0;
    const name: []const u8 = if (h_bit == 1) blk: {
        const n = try huffman.decode(name_raw, scratch[str_pos..]);
        const s = scratch[str_pos .. str_pos + n];
        str_pos += n;
        break :blk s;
    } else name_raw;

    const val = try string.decode(buf[pos..], scratch[str_pos..]);
    pos += val.consumed;

    try insert(table, name, val.value);
    return pos;
}

// §4.3.1  Set Dynamic Table Capacity
//   001 [5-bit capacity]
fn setCapacity(buf: []const u8, table: *DynamicTable) Error!usize {
    const cap = try int.decode(buf, 5);
    const new_capacity = std.math.cast(usize, cap.value) orelse return error.InvalidCapacity;
    table.setCapacity(new_capacity) catch return error.InvalidCapacity;
    return cap.consumed;
}

// §4.3.4  Duplicate
//   000 [5-bit relative index]
fn duplicate(buf: []const u8, table: *DynamicTable, scratch: []u8) Error!usize {
    const index = try int.decode(buf, 5);
    const entry = try referencedEntry(table, index.value);

    // Making room for the copy can evict the original or move it, so copy
    // both strings out of the table first (RFC 9204 §3.2.2).
    const len = entry.name.len + entry.value.len;
    if (len > scratch.len) return error.BufferTooSmall;
    const name = scratch[0..entry.name.len];
    const value = scratch[entry.name.len..len];
    @memcpy(name, entry.name);
    @memcpy(value, entry.value);

    try insert(table, name, value);
    return index.consumed;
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
    try t.setCapacity(512);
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
    try t.setCapacity(512);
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
    try t.setCapacity(512);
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

test "processInstruction: inserts need Set Dynamic Table Capacity first" {
    var data: [220]u8 = undefined;
    var slots: [6]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 220);
    var scratch: [220]u8 = undefined;

    // Static name ref and literal name, with empty strings and with "/".
    for ([_][]const u8{ "\xc0\x00", "\x40\x00" }) |bytes| {
        try std.testing.expectError(error.EntryTooLarge, processInstruction(bytes, &t, &scratch));
    }
    for ([_][]const u8{ "\xc1\x01/", "\x41a\x00" }) |bytes| {
        try std.testing.expectError(error.StringTooLarge, processInstruction(bytes, &t, &scratch));
    }
    try std.testing.expectEqual(@as(u64, 0), t.insert_count);

    // Capacity 220, then the same kind of insert.
    try std.testing.expectEqual(@as(usize, 6), try processBytes("\x3f\xbd\x01\xc1\x01/", &t, &scratch));
    try expectEntry(&t, 0, ":path", "/");
}

// ---- Regression tests: attacker-controlled integers (#2) ------------------

test "processInstruction: static name index beyond u7 returns InvalidIndex (#2)" {
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 512);
    try t.setCapacity(512);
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
    try t.setCapacity(512);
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
    try t.setCapacity(512);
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
    try t.setCapacity(512);
    var scratch: [512]u8 = undefined;

    // Insert With Literal Name, H=0, name length 2^64-1: pos + name_raw_len overflowed.
    var buf: [16]u8 = undefined;
    const n = try int.encode(&buf, 5, std.math.maxInt(u64));
    buf[0] |= 0x40;
    try std.testing.expectError(error.StringTooLarge, processInstruction(buf[0..n], &t, &scratch));
}

test "processInstruction: capacity 2^64-1 returns InvalidCapacity (#2)" {
    var data: [512]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 512);
    try t.setCapacity(512);
    var scratch: [512]u8 = undefined;

    // Set Dynamic Table Capacity with a value that does not fit in usize on
    // 32-bit targets and exceeds max_capacity everywhere.
    var buf: [16]u8 = undefined;
    const n = try int.encode(&buf, 5, std.math.maxInt(u64));
    buf[0] |= 0x20;
    try std.testing.expectError(error.InvalidCapacity, processInstruction(buf[0..n], &t, &scratch));
}

// ---- Regression tests: name reference vs. eviction (#3) -------------------

test "processInstruction: dynamic name ref to an entry that is evicted by the insert (#3)" {
    var data: [100]u8 = undefined;
    var slots: [16]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 100);
    try t.setCapacity(100);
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
    try t.setCapacity(100);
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
    try t.setCapacity(128);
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

test "processInstruction: value length that fills the table is buffered, one over is rejected (#5)" {
    var data: [128]u8 = undefined;
    var slots: [4]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 128);
    try t.setCapacity(128);
    var scratch: [128]u8 = undefined;
    // Static name ref :path (index 1) leaves 128 - 32 - 5 = 91 bytes. No value bytes yet.
    try std.testing.expectError(error.Incomplete, processInstruction("\xc1\x5b", &t, &scratch));
    // Value length 92: rejected from the prefix alone.
    try std.testing.expectError(error.StringTooLarge, processInstruction("\xc1\x5c", &t, &scratch));

    // A referenced dynamic name of 6 bytes leaves 90.
    try t.insert("x-name", "");
    try std.testing.expectError(error.Incomplete, processInstruction("\x80\x5a", &t, &scratch));
    try std.testing.expectError(error.StringTooLarge, processInstruction("\x80\x5b", &t, &scratch));
}

test "processInstruction: literal name and value longer than the table allows are rejected (#5)" {
    var data: [64]u8 = undefined;
    var slots: [4]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 64);
    try t.setCapacity(64);
    var scratch: [64]u8 = undefined;
    // 64 - 32 = 32 bytes for name and value.
    // 01 H=0 [5-bit len]: 32 = 31 + 1 → 0x5f 0x01; 33 → 0x5f 0x02.
    try std.testing.expectError(error.Incomplete, processInstruction("\x5f\x01", &t, &scratch));
    try std.testing.expectError(error.StringTooLarge, processInstruction("\x5f\x02", &t, &scratch));
    // A 1-byte name leaves 31 for the value.
    try std.testing.expectError(error.Incomplete, processInstruction("\x41x\x1f", &t, &scratch));
    try std.testing.expectError(error.StringTooLarge, processInstruction("\x41x\x20", &t, &scratch));
    // Huge value length after a short literal name.
    const huge = [_]u8{ 0x41, 'x', 0x7f, 0xff, 0xff, 0xff, 0xff, 0x0f };
    try std.testing.expectError(error.StringTooLarge, processInstruction(&huge, &t, &scratch));
}

// ---- Huffman strings vs. capacity (#62) ------------------------------------

/// Write `len` copies of '\n', whose 30-bit code is among the longest, as a
/// Huffman string with a `prefix`-bit length. `flags` holds the other bits of
/// the first byte, including H.
fn writeLongCoded(dst: []u8, prefix: u4, flags: u8, len: usize) !usize {
    var plain: [256]u8 = undefined;
    @memset(plain[0..len], '\n');
    const coded_len = huffman.encodedLen(plain[0..len]);
    const n = try int.encode(dst, prefix, coded_len);
    dst[0] |= flags;
    return n + try huffman.encode(plain[0..len], dst[n..]);
}

test "processInstruction: Huffman strings count by their decoded length (#62)" {
    var data: [128]u8 = undefined;
    var slots: [4]DynamicTable.Slot = undefined;
    var scratch: [128]u8 = undefined;
    var buf: [512]u8 = undefined;
    const long: [97]u8 = @splat('\n');

    // Name and value lengths that exactly fill the table (96 bytes besides the
    // 32 of the entry), then one byte more. A null name length means the static
    // name ":path" (5 bytes).
    const Case = struct { name: ?usize, value: usize };
    for ([_]Case{
        .{ .name = null, .value = 91 },
        .{ .name = 96, .value = 0 },
        .{ .name = 0, .value = 96 },
        .{ .name = 48, .value = 48 },
    }) |case| {
        for ([_]usize{ 0, 1 }) |extra| {
            var t = DynamicTable.init(&data, &slots, 128);
            try t.setCapacity(128);

            var len: usize = 0;
            if (case.name) |name_len| {
                len += try writeLongCoded(&buf, 5, 0x60, name_len);
            } else {
                buf[0] = 0xc1;
                len += 1;
            }
            const value_len = case.value + extra;
            len += try writeLongCoded(buf[len..], 7, 0x80, value_len);
            // The coded form is well over the capacity.
            try std.testing.expect(len > 2 * t.capacity);

            if (extra == 0) {
                for (0..len) |end| {
                    try std.testing.expectError(error.Incomplete, processInstruction(buf[0..end], &t, &scratch));
                }
                try std.testing.expectEqual(len, try processInstruction(buf[0..len], &t, &scratch));
                const name = if (case.name) |name_len| long[0..name_len] else ":path";
                try expectEntry(&t, 0, name, long[0..value_len]);
                try std.testing.expectEqual(@as(usize, 128), t.current_size);
            } else {
                try std.testing.expectError(error.StringTooLarge, processInstruction(buf[0..len], &t, &scratch));
                try std.testing.expectEqual(@as(u64, 0), t.insert_count);
            }
        }
    }
}

test "processInstruction: Huffman length limit follows the longest code (#62)" {
    var data: [128]u8 = undefined;
    var slots: [4]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 128);
    try t.setCapacity(128);
    var scratch: [128]u8 = undefined;
    var buf: [16]u8 = undefined;

    // A literal name has 128 - 32 = 96 bytes. They take at most
    // (96 * 30 + 7) / 8 = 360 coded bytes; 361 decode to at least 97.
    for ([_]usize{ 360, 361 }) |coded_len| {
        const expected: Error = if (coded_len == 360) error.Incomplete else error.StringTooLarge;
        const n = try int.encode(&buf, 5, coded_len);
        buf[0] |= 0x60;
        try std.testing.expectError(expected, processInstruction(buf[0..n], &t, &scratch));
    }

    // A value after the static name ":path" has 91: at most 342 coded bytes.
    for ([_]usize{ 342, 343 }) |coded_len| {
        const expected: Error = if (coded_len == 342) error.Incomplete else error.StringTooLarge;
        buf[0] = 0xc1;
        const v = 1 + try int.encode(buf[1..], 7, coded_len);
        buf[1] |= 0x80;
        try std.testing.expectError(expected, processInstruction(buf[0..v], &t, &scratch));
    }

    // A length of 2^64-1 is refused too.
    const n = try int.encode(&buf, 5, std.math.maxInt(u64));
    buf[0] |= 0x60;
    try std.testing.expectError(error.StringTooLarge, processInstruction(buf[0..n], &t, &scratch));
}

test "processInstruction: Huffman string that decodes past the capacity (#62)" {
    var data: [64]u8 = undefined;
    var slots: [2]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 64);
    try t.setCapacity(64);

    // 80 bytes of 'a' code to 50, so the length prefix is within the capacity.
    const plain: [80]u8 = @splat('a');
    var buf: [64]u8 = undefined;
    buf[0] = 0xc1;
    const len = 1 + try string.encode(&plain, buf[1..]);

    // A scratch buffer of the capacity cannot hold the value; a larger one
    // can, and the table then refuses the entry.
    var scratch: [128]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, processInstruction(buf[0..len], &t, scratch[0..64]));
    try std.testing.expectError(error.EntryTooLarge, processInstruction(buf[0..len], &t, &scratch));
    try std.testing.expectEqual(@as(u64, 0), t.insert_count);
}

test "processInstruction: a literal Huffman name is decoded after the value arrives" {
    var data: [128]u8 = undefined;
    var slots: [4]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 128);
    try t.setCapacity(128);
    var scratch: [128]u8 = undefined;

    // A name that is not a valid Huffman string, and a 2-byte value.
    const buf = "\x61\x00\x02ab";
    for (0..buf.len) |end| {
        try std.testing.expectError(error.Incomplete, processInstruction(buf[0..end], &t, &scratch));
    }
    try std.testing.expectError(error.InvalidCode, processInstruction(buf, &t, &scratch));
}

// ---- RFC 9204 Appendix B encoder stream ------------------------------------

/// The encoder stream of B.2 to B.5, in order.
const appendix_b = [_][]const u8{
    // B.2: Set Dynamic Table Capacity 220, two inserts with static names.
    "\x3f\xbd\x01" ++ "\xc0\x0fwww.example.com" ++ "\xc1\x0c/sample/path",
    // B.3: Insert With Literal Name.
    "\x4acustom-key\x0ccustom-value",
    // B.4: Duplicate, relative index 2.
    "\x02",
    // B.5: Insert With Name Reference, dynamic relative index 1.
    "\x81\x0dcustom-value2",
};

fn expectEntry(t: *const DynamicTable, absolute: u64, name: []const u8, value: []const u8) !void {
    const e = t.get(absolute) orelse return error.TestExpectedEqual;
    try std.testing.expectEqualStrings(name, e.name);
    try std.testing.expectEqualStrings(value, e.value);
}

/// The dynamic table after B.5.
fn expectAppendixBTable(t: *const DynamicTable) !void {
    try std.testing.expectEqual(@as(u64, 5), t.insert_count);
    try std.testing.expectEqual(@as(usize, 215), t.current_size);
    try std.testing.expect(t.get(0) == null);
    try expectEntry(t, 1, ":path", "/sample/path");
    try expectEntry(t, 2, "custom-key", "custom-value");
    try expectEntry(t, 3, ":authority", "www.example.com");
    try expectEntry(t, 4, "custom-key", "custom-value2");
}

test "processBytes: RFC 9204 Appendix B encoder stream" {
    var data: [220]u8 = undefined;
    var slots: [6]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 220);
    var scratch: [220]u8 = undefined;

    const inserts = [_]u64{ 2, 3, 4, 5 };
    const sizes = [_]usize{ 106, 160, 217, 215 };
    for (appendix_b, inserts, sizes) |bytes, count, size| {
        try std.testing.expectEqual(bytes.len, try processBytes(bytes, &t, &scratch));
        try std.testing.expectEqual(count, t.insert_count);
        try std.testing.expectEqual(size, t.current_size);
    }
    try expectAppendixBTable(&t);
}

test "processBytes: the Appendix B stream split at every pair of points" {
    const stream = appendix_b[0] ++ appendix_b[1] ++ appendix_b[2] ++ appendix_b[3];
    var data: [220]u8 = undefined;
    var slots: [6]DynamicTable.Slot = undefined;
    var scratch: [220]u8 = undefined;

    for (0..stream.len + 1) |first| {
        for (first..stream.len + 1) |second| {
            var t = DynamicTable.init(&data, &slots, 220);
            var pos: usize = 0;
            for ([_]usize{ first, second, stream.len }) |end| {
                pos += try processBytes(stream[pos..end], &t, &scratch);
            }
            try std.testing.expectEqual(stream.len, pos);
            try expectAppendixBTable(&t);
        }
    }
}

test "processBytes: an error after complete instructions" {
    var data: [220]u8 = undefined;
    var slots: [6]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 220);
    try t.setCapacity(220);
    var scratch: [220]u8 = undefined;

    try std.testing.expectError(error.InvalidIndex, processBytes("\xc1\x01/\x01", &t, &scratch));
    try std.testing.expectEqual(@as(u64, 1), t.insert_count);
}

// ---- Duplicate (§4.3.4) -----------------------------------------------------

test "processInstruction: Duplicate of an entry that the copy evicts" {
    var data: [76]u8 = undefined;
    var slots: [2]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 76);
    try t.setCapacity(76);
    var scratch: [76]u8 = undefined;

    try t.insert("aaaa", "11"); // 38 bytes
    try t.insert("bbbb", "22"); // 38 bytes, table and slots full
    // Relative index 1 is "aaaa", the entry the copy evicts.
    try std.testing.expectEqual(@as(usize, 1), try processInstruction("\x01", &t, &scratch));

    try std.testing.expect(t.get(0) == null);
    try expectEntry(&t, 1, "bbbb", "22");
    try expectEntry(&t, 2, "aaaa", "11");
}

test "processInstruction: Duplicate of an entry that moves during eviction" {
    var data: [76]u8 = undefined;
    var slots: [2]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 76);
    try t.setCapacity(76);
    var scratch: [76]u8 = undefined;

    try t.insert("aaaa", "11");
    try t.insert("bbbb", "22");
    // Relative index 0 is "bbbb", which compaction moves to offset 0.
    _ = try processInstruction("\x00", &t, &scratch);

    try expectEntry(&t, 1, "bbbb", "22");
    try expectEntry(&t, 2, "bbbb", "22");
}

test "processInstruction: Duplicate of the only entry that fits" {
    var data: [38]u8 = undefined;
    var slots: [1]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 38);
    try t.setCapacity(38);
    var scratch: [38]u8 = undefined;

    try t.insert("aaaa", "11");
    _ = try processInstruction("\x00", &t, &scratch);

    try std.testing.expectEqual(@as(u64, 2), t.insert_count);
    try expectEntry(&t, 1, "aaaa", "11");
}

test "processInstruction: Duplicate with a multi-byte index" {
    var data: [2048]u8 = undefined;
    var slots: [64]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 2048);
    try t.setCapacity(2048);
    var scratch: [2048]u8 = undefined;

    try t.insert("first", "1");
    for (0..40) |_| try t.insert("x", "");
    // Relative index 40 = 31 + 9.
    try std.testing.expectError(error.Incomplete, processInstruction("\x1f", &t, &scratch));
    try std.testing.expectEqual(@as(usize, 2), try processInstruction("\x1f\x09", &t, &scratch));
    try expectEntry(&t, 41, "first", "1");
}

test "processInstruction: references to missing entries return InvalidIndex" {
    var data: [68]u8 = undefined;
    var slots: [4]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 68);
    try t.setCapacity(68);
    var scratch: [68]u8 = undefined;

    // Empty table.
    try std.testing.expectError(error.InvalidIndex, processInstruction("\x00", &t, &scratch));
    for (0..3) |_| try t.insert("a", "1"); // the first is evicted
    // Relative index 2 was evicted, 3 was never inserted.
    try std.testing.expectError(error.InvalidIndex, processInstruction("\x02", &t, &scratch));
    try std.testing.expectError(error.InvalidIndex, processInstruction("\x03", &t, &scratch));
    try std.testing.expectError(error.InvalidIndex, processInstruction("\x82\x00", &t, &scratch));
    try std.testing.expectEqual(@as(u64, 3), t.insert_count);
}

// ---- Capacity and slot limits -----------------------------------------------

test "processInstruction: capacity above the maximum returns InvalidCapacity" {
    var data: [220]u8 = undefined;
    var slots: [6]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 220);
    var scratch: [220]u8 = undefined;

    // 221 = 31 + 190.
    try std.testing.expectError(error.InvalidCapacity, processInstruction("\x3f\xbe\x01", &t, &scratch));
}

test "processInstruction: entry larger than the capacity is refused" {
    var data: [64]u8 = undefined;
    var slots: [2]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 64);
    try t.setCapacity(64);
    var scratch: [64]u8 = undefined;

    // Name and value each within 32 bytes, 33 bytes together.
    const long: [23]u8 = @splat('a');
    const longer: [28]u8 = @splat('a');
    try std.testing.expectError(error.StringTooLarge, processInstruction("\x4a0123456789\x17" ++ long, &t, &scratch));
    // Static name ":path" (5) and a 28-byte value.
    try std.testing.expectError(error.StringTooLarge, processInstruction("\xc1\x1c" ++ longer, &t, &scratch));
    // A Huffman name can be longer than its coded length shows: 20 bytes of
    // 'a' in 13, with a 20-byte value.
    const name: [20]u8 = @splat('a');
    var buf: [64]u8 = undefined;
    var len = try int.encode(&buf, 5, huffman.encodedLen(&name));
    buf[0] |= 0x60;
    len += try huffman.encode(&name, buf[len..]);
    buf[len] = name.len;
    @memcpy(buf[len + 1 ..][0..name.len], &name);
    try std.testing.expectError(error.EntryTooLarge, processInstruction(buf[0 .. len + 1 + name.len], &t, &scratch));
    // Nothing fits after the capacity drops to 0.
    _ = try processInstruction("\x20", &t, &scratch);
    try std.testing.expectError(error.EntryTooLarge, processInstruction("\xc1\x00", &t, &scratch));
}

test "processInstruction: no free slot returns OutOfSlots" {
    var data: [220]u8 = undefined;
    var slots: [1]DynamicTable.Slot = undefined;
    var t = DynamicTable.init(&data, &slots, 220);
    try t.setCapacity(220);
    var scratch: [220]u8 = undefined;

    _ = try processInstruction("\xc1\x01/", &t, &scratch);
    for ([_][]const u8{ "\xc1\x01/", "\x41a\x00", "\x80\x00", "\x00" }) |bytes| {
        try std.testing.expectError(error.OutOfSlots, processInstruction(bytes, &t, &scratch));
    }
    try std.testing.expectEqual(@as(u64, 1), t.insert_count);
}
