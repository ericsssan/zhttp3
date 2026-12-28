// QPACK fuzz and corpus tests.
//
// Every QPACK parser consumes bytes from the peer, so none of them may panic
// (or, in ReleaseFast, hit undefined behaviour) on any input. Errors are fine.
//
// Two entry points share `parseAll`:
//
//   * "fuzz: QPACK parsers never panic" — a `std.testing.fuzz` target. Under
//     `zig build test` it runs only the seed corpus; under
//     `zig build test --fuzz` the fuzzer mutates it continuously.
//
//   * "corpus: QPACK parsers survive mutated seeds" — a deterministic test
//     that applies seeded random mutations to the same corpus, biased towards
//     the multi-byte integers that caused #2. It runs in every CI build.
//
// The round-trip targets check that what an encoder writes decodes back to the
// same thing.
//
// Besides "no panic", parseAll checks that a dynamic name reference inserts
// the referenced name (#3), and checks Required Insert Count decoding and
// blocked-stream detection against an independent reference (#7).

const std = @import("std");
const decoder = @import("decoder.zig");
const encoder_stream = @import("encoder_stream.zig");
const int = @import("int.zig");
const string = @import("string.zig");
const huffman = @import("huffman.zig");
const encoder = @import("encoder.zig");
const static_table = @import("static_table.zig");
const DynamicTable = @import("dynamic_table.zig").DynamicTable;
const Field = @import("types.zig").Field;

/// Feed `input` to every QPACK parser: header blocks (with and without a
/// dynamic table), encoder stream instructions, and the integer, string and
/// Huffman primitives. Returns normally unless a parser panics or one of the
/// checks below fails.
pub fn parseAll(input: []const u8) void {
    var fields: [16]Field = undefined;
    var strings: [256]u8 = undefined;

    // Header block, static table only.
    _ = decoder.decode(input, &fields, &strings, null) catch {};

    // Header block against a dynamic table (max capacity 256, so MaxEntries
    // = 8 and FullRange = 16) after 0, 4 and 20 inserts. 20 inserts wrap the
    // Required Insert Count encoding past FullRange (#7).
    var dyn_data: [256]u8 = undefined;
    var dyn_slots: [16]DynamicTable.Slot = undefined;
    var dyn = DynamicTable.init(&dyn_data, &dyn_slots, 256);
    dyn.setCapacity(256) catch unreachable;
    var names: [20][4]u8 = undefined;
    for (0..20) |i| {
        if (i == 0 or i == 4) checkHeaderBlock(input, &dyn, &fields, &strings);
        const name = std.fmt.bufPrint(&names[i], "h{d}", .{i}) catch unreachable;
        dyn.insert(name, "v") catch unreachable;
    }
    checkHeaderBlock(input, &dyn, &fields, &strings);

    // Encoder stream: apply instructions until one fails or input runs out,
    // then decode the input as a header block against the resulting table.
    // Seeds that start with Set Dynamic Table Capacity shrink it so that
    // inserts evict entries.
    var enc_data: [256]u8 = undefined;
    var enc_slots: [16]DynamicTable.Slot = undefined;
    var table = DynamicTable.init(&enc_data, &enc_slots, 256);
    // Raised here so that inputs without Set Dynamic Table Capacity can insert.
    table.setCapacity(256) catch unreachable;
    var scratch: [256]u8 = undefined;
    var pos: usize = 0;
    while (pos < input.len) {
        // Insert With Name Reference to a dynamic entry must insert that
        // entry's name, and Duplicate its name and value, even if making room
        // evicts or moves it (#3).
        var ref_name: [256]u8 = undefined;
        var ref_value: [256]u8 = undefined;
        var ref_len: ?usize = null;
        var ref_value_len: ?usize = null;
        const is_duplicate = input[pos] & 0xe0 == 0;
        if (input[pos] & 0xc0 == 0x80 or is_duplicate) {
            if (int.decode(input[pos..], if (is_duplicate) 5 else 6)) |idx| {
                if (idx.value < table.insert_count) {
                    if (table.get(table.insert_count - 1 - idx.value)) |e| {
                        @memcpy(ref_name[0..e.name.len], e.name);
                        ref_len = e.name.len;
                        if (is_duplicate) {
                            @memcpy(ref_value[0..e.value.len], e.value);
                            ref_value_len = e.value.len;
                        }
                    }
                }
            } else |_| {}
        }

        const n = encoder_stream.processInstruction(input[pos..], &table, &scratch) catch break;
        if (n == 0 or n > input.len - pos) @panic("processInstruction: bad consumed count");
        pos += n;

        if (ref_len) |len| {
            const newest = table.get(table.insert_count - 1) orelse
                @panic("processInstruction: inserted entry missing");
            if (!std.mem.eql(u8, newest.name, ref_name[0..len]))
                @panic("processInstruction: wrong name for dynamic name reference");
            if (ref_value_len) |value_len| {
                if (!std.mem.eql(u8, newest.value, ref_value[0..value_len]))
                    @panic("processInstruction: wrong value for Duplicate");
            }
        }
    }
    checkHeaderBlock(input, &table, &fields, &strings);

    // Primitives.
    inline for (1..9) |prefix| {
        if (int.decode(input, prefix)) |r| {
            if (r.consumed > input.len) @panic("int.decode: bad consumed count");
        } else |_| {}
    }
    if (string.decode(input, &strings)) |r| {
        if (r.consumed > input.len) @panic("string.decode: bad consumed count");
    } else |_| {}
    _ = huffman.decode(input, &strings) catch {};
}

/// Decode `input` as a header block against `dyn` and check the Required
/// Insert Count handling (RFC 9204 §4.5.1.1, §2.1.2) against `expectedRic`.
fn checkHeaderBlock(input: []const u8, dyn: *const DynamicTable, fields: []Field, strings: []u8) void {
    const result = decoder.decode(input, fields, strings, dyn);

    const encoded = (int.decode(input, 8) catch return).value;
    const expected = expectedRic(encoded, dyn.max_capacity, dyn.insert_count);
    if (decoder.decodeRequiredInsertCount(encoded, dyn.max_capacity, dyn.insert_count)) |ric| {
        if (expected == null or expected.? != ric) @panic("decodeRequiredInsertCount: wrong value");
    } else |_| {
        if (expected != null) @panic("decodeRequiredInsertCount: rejected a valid encoding");
    }

    if (result) |_| {
        // Decoding can only succeed once all required inserts have arrived.
        if (expected) |ric| if (ric > dyn.insert_count) @panic("decode: blocked stream decoded");
    } else |err| switch (err) {
        error.BlockedStream => {
            const ric = expected orelse @panic("decode: invalid RIC reported as blocked");
            if (ric <= dyn.insert_count) @panic("decode: unblocked stream reported as blocked");
        },
        else => {},
    }
}

/// Independent reference for the Required Insert Count: the unique value
/// R ≥ 1 with R ≡ encoded - 1 (mod FullRange) in the window
/// (TotalNumberOfInserts + MaxEntries - FullRange, TotalNumberOfInserts + MaxEntries],
/// or null if there is none or `encoded` is out of range. 0 encodes 0.
fn expectedRic(encoded: u64, max_capacity: usize, total_inserts: u64) ?u64 {
    if (encoded == 0) return 0;
    const max_entries: u128 = max_capacity / 32;
    const full_range = 2 * max_entries;
    if (encoded > full_range) return null;
    const hi: u128 = total_inserts + max_entries;
    const want = encoded - 1;
    // Largest value ≤ hi that is ≡ want (mod full_range), if it is ≥ 1.
    const below = (hi + full_range - want) % full_range;
    if (below >= hi) return null;
    return @intCast(hi - below);
}

/// Seed inputs: valid header blocks and encoder stream instructions, plus the
/// inputs that crashed or misled the parsers before #2, #3 and #7 were fixed.
const seeds = [_][]const u8{
    // Empty header block; indexed static :method GET; multi-byte static index.
    &.{ 0x00, 0x00 },
    &.{ 0x00, 0x00, 0xd1 },
    &.{ 0x00, 0x00, 0xff, 0x08 },
    // RFC 9204 B.1: literal with static name reference, :path /index.html.
    &.{ 0x00, 0x00, 0x51, 0x0b, '/', 'i', 'n', 'd', 'e', 'x', '.', 'h', 't', 'm', 'l' },
    // Literal with literal name, Huffman value.
    &.{ 0x00, 0x00, 0x23, 'f', 'o', 'o', 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff },
    // Dynamic references: indexed, post-base indexed, name ref, post-base name ref.
    &.{ 0x05, 0x00, 0x80, 0x10, 0x41, 0x01, 'v', 0x01, 0x01, 'w' },
    &.{ 0x04, 0x81, 0x80, 0x10 },
    // RFC 9204 B.2 and B.4 header blocks.
    &.{ 0x03, 0x81, 0x10, 0x11 },
    &.{ 0x05, 0x00, 0x80, 0xc1, 0x81 },
    // Required Insert Count 4 with 4 inserts; 20 (wrapped, encoded 5) with 20
    // inserts; above the insert count (blocked); above FullRange (invalid).
    &.{ 0x05, 0x00, 0x80, 0x81, 0x82, 0x83 },
    &.{ 0x06, 0x00, 0x80 },
    &.{ 0x09, 0x00, 0x80 },
    &.{ 0x11, 0x00 },
    // RFC 9204 B.2 encoder stream: set capacity 220, two inserts with static
    // name reference, then an insert with dynamic name reference.
    &.{ 0x3f, 0xbd, 0x01, 0xc0, 0x0f, 'w', 'w', 'w', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0xc1, 0x0c, '/', 's', 'a', 'm', 'p', 'l', 'e', '/', 'p', 'a', 't', 'h', 0x81, 0x01, 'x' },
    // Encoder stream: insert with literal name.
    &.{ 0x4a, 'c', 'u', 's', 't', 'o', 'm', '-', 'k', 'e', 'y', 0x0c, 'c', 'u', 's', 't', 'o', 'm', '-', 'v', 'a', 'l', 'u', 'e' },
    // RFC 9204 B.2 to B.5 encoder stream: B.2 as above, a literal-name insert
    // (B.3), a duplicate (B.4) and an insert that evicts (B.5).
    &.{ 0x3f, 0xbd, 0x01, 0xc0, 0x0f, 'w', 'w', 'w', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0xc1, 0x0c, '/', 's', 'a', 'm', 'p', 'l', 'e', '/', 'p', 'a', 't', 'h', 0x4a, 'c', 'u', 's', 't', 'o', 'm', '-', 'k', 'e', 'y', 0x0c, 'c', 'u', 's', 't', 'o', 'm', '-', 'v', 'a', 'l', 'u', 'e', 0x02, 0x81, 0x0d, 'c', 'u', 's', 't', 'o', 'm', '-', 'v', 'a', 'l', 'u', 'e', '2' },
    // #2 PoC: static name ref with a value length of 2^64 - 1.
    &.{ 0x00, 0x00, 0x51, 0x7f, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 },
    // #2 PoC: encoder stream insert with static name index 190.
    &.{ 0xff, 0x7f, 0x00 },
    // #2: literal name length 2^64 - 1.
    &.{ 0x00, 0x00, 0x2f, 0xf8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 },
    // #3: encoder stream that sets capacity 100, inserts two entries, then
    // inserts with dynamic name references that evict (0x81) or move (0x80)
    // the referenced entry.
    &.{ 0x3f, 0x45, 0x44, 'a', 'a', 'a', 'a', 0x00, 0x44, 'b', 'b', 'b', 'b', 0x00, 0x81, 0x00 },
    &.{ 0x3f, 0x45, 0x44, 'a', 'a', 'a', 'a', 0x00, 0x44, 'b', 'b', 'b', 'b', 0x00, 0x80, 0x01, 'x' },
    // Capacity 76, two inserts that fill it, then duplicates of the entry the
    // copy evicts (0x01) and of the one compaction moves (0x00).
    &.{ 0x3f, 0x2d, 0x44, 'a', 'a', 'a', 'a', 0x02, '1', '1', 0x44, 'b', 'b', 'b', 'b', 0x02, '2', '2', 0x01, 0x00 },
};

/// Seeds in the format `std.testing.Smith.slice` reads when a fuzz test runs
/// without the fuzzer: a little-endian u32 length, then the bytes.
fn smithCorpus(comptime inputs: []const []const u8) [inputs.len][]const u8 {
    var out: [inputs.len][]const u8 = undefined;
    for (inputs, 0..) |s, i| {
        const encoded = std.mem.toBytes(std.mem.nativeToLittle(u32, s.len)) ++ s[0..s.len].*;
        out[i] = &encoded;
    }
    return out;
}

const smith_corpus = smithCorpus(&seeds);

fn fuzzOne(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    parseAll(buf[0..len]);
}

test "fuzz: QPACK parsers never panic" {
    try std.testing.fuzz({}, fuzzOne, .{ .corpus = &smith_corpus });
}

/// Huffman, string and integer round trips: decode(encode(x)) == x, and for
/// Huffman also encode(decode(x)) == x, since each string has one valid coding.
fn checkPrimitiveRoundTrips(input: []const u8) !void {
    const str = input[0..@min(input.len, 256)];
    var coded: [1100]u8 = undefined;
    var plain: [1100]u8 = undefined;

    const coded_len = try huffman.encode(str, &coded);
    try std.testing.expectEqual(huffman.encodedLen(str), coded_len);
    const plain_len = try huffman.decode(coded[0..coded_len], &plain);
    try std.testing.expectEqualSlices(u8, str, plain[0..plain_len]);

    if (huffman.decode(str, &plain)) |n| {
        const m = try huffman.encode(plain[0..n], &coded);
        try std.testing.expectEqualSlices(u8, str, coded[0..m]);
    } else |_| {}

    const string_len = try string.encode(str, &coded);
    const decoded = try string.decode(coded[0..string_len], &plain);
    try std.testing.expectEqual(string_len, decoded.consumed);
    try std.testing.expectEqualSlices(u8, str, decoded.value);

    var word: [8]u8 = @splat(0);
    @memcpy(word[0..@min(input.len, 8)], input[0..@min(input.len, 8)]);
    const value = std.mem.readInt(u64, &word, .little);
    inline for (1..9) |prefix| {
        const n = try int.encode(&coded, prefix, value);
        const r = try int.decode(coded[0..n], prefix);
        try std.testing.expectEqual(value, r.value);
        try std.testing.expectEqual(n, r.consumed);
    }
}

/// Split `input` into header fields. Each starts with a selector byte that
/// takes the name, and optionally the value, from the static table or from the
/// input, so that every encoder representation is reachable. Returns the number
/// of fields, and in `insert` which of them to add to the dynamic table.
fn buildFields(input: []const u8, out: []Field, insert: []bool) usize {
    var rest = input;
    var count: usize = 0;
    while (rest.len >= 4 and count < out.len) {
        const sel = rest[0];
        const entry = static_table.table[rest[1] % static_table.table.len];
        const name_len = @min(rest[2] % 32, rest.len - 4);
        const value_len = @min(rest[3] % 64, rest.len - 4 - name_len);
        const name = rest[4..][0..name_len];
        const value = rest[4 + name_len ..][0..value_len];
        out[count] = .{
            .name = if (sel & 1 != 0) entry.name else name,
            .value = if (sel & 2 != 0) entry.value else value,
        };
        insert[count] = sel & 4 != 0;
        count += 1;
        rest = rest[4 + name_len + value_len ..];
    }
    return count;
}

/// QPACK encode → decode returns the input fields, with and without a dynamic
/// table.
fn checkFieldRoundTrip(input: []const u8) !void {
    var fields: [16]Field = undefined;
    var insert: [16]bool = undefined;
    const count = buildFields(input, &fields, &insert);

    var data: [256]u8 = undefined;
    var slots: [8]DynamicTable.Slot = undefined;
    var dyn = DynamicTable.init(&data, &slots, 256);
    dyn.setCapacity(256) catch unreachable;
    for (fields[0..count], insert[0..count]) |f, wanted| {
        // A full table is fine: the field is then encoded without it.
        if (wanted) dyn.insert(f.name, f.value) catch {};
    }

    for ([_]?*const DynamicTable{ null, &dyn }) |table| {
        var block: [4096]u8 = undefined;
        const len = try encoder.encode(fields[0..count], &block, table);
        var decoded: [16]Field = undefined;
        var strings: [4096]u8 = undefined;
        const n = try decoder.decode(block[0..len], &decoded, &strings, table);
        try std.testing.expectEqual(count, n);
        for (fields[0..count], decoded[0..n]) |want, got| {
            try std.testing.expectEqualStrings(want.name, got.name);
            try std.testing.expectEqualStrings(want.value, got.value);
        }
    }
}

const round_trip_seeds = [_][]const u8{
    "www.example.com",
    // RFC 7541 C.4.1: Huffman coding of "www.example.com".
    &.{ 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff },
    // Fields: indexed static, static name with literal value, literal name,
    // and two that go into the dynamic table.
    &([_]u8{ 3, 17, 0, 0 } ++ [_]u8{ 1, 0, 0, 15 } ++ "www.example.com".*),
    &([_]u8{ 4, 0, 10, 12 } ++ "custom-keycustom-value".* ++ [_]u8{ 5, 1, 0, 12 } ++ "/sample/path".*),
};
const round_trip_corpus = smithCorpus(&round_trip_seeds);

fn fuzzPrimitives(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    try checkPrimitiveRoundTrips(buf[0..len]);
}

test "fuzz: Huffman, string and integer round trips" {
    try std.testing.fuzz({}, fuzzPrimitives, .{ .corpus = &round_trip_corpus });
}

fn fuzzFields(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    try checkFieldRoundTrip(buf[0..len]);
}

test "fuzz: QPACK field section round trip" {
    try std.testing.fuzz({}, fuzzFields, .{ .corpus = &round_trip_corpus });
}

/// Integer values that overflow careless length and index arithmetic.
const big_values = [_]u64{
    std.math.maxInt(u64),
    std.math.maxInt(u64) - 1,
    1 << 63,
    (1 << 62) - 1,
    1 << 32,
    1 << 16,
};

/// Write a mutated copy of `seed` into `out` and return its length.
fn mutate(r: std.Random, seed: []const u8, out: []u8) usize {
    var len = @min(seed.len, out.len);
    @memcpy(out[0..len], seed[0..len]);

    const rounds = r.intRangeAtMost(usize, 1, 4);
    for (0..rounds) |_| {
        switch (r.uintLessThan(u8, 6)) {
            // Flip a bit.
            0 => if (len > 0) {
                out[r.uintLessThan(usize, len)] ^= @as(u8, 1) << r.int(u3);
            },
            // Overwrite a byte with a boundary value.
            1 => if (len > 0) {
                const vals = [_]u8{ 0x00, 0x01, 0x1f, 0x20, 0x3f, 0x40, 0x7f, 0x80, 0xbf, 0xc0, 0xfe, 0xff };
                out[r.uintLessThan(usize, len)] = vals[r.uintLessThan(usize, vals.len)];
            },
            // Insert a random byte.
            2 => if (len < out.len) {
                const at = r.uintAtMost(usize, len);
                std.mem.copyBackwards(u8, out[at + 1 .. len + 1], out[at..len]);
                out[at] = r.int(u8);
                len += 1;
            },
            // Delete a byte.
            3 => if (len > 0) {
                const at = r.uintLessThan(usize, len);
                std.mem.copyForwards(u8, out[at .. len - 1], out[at + 1 .. len]);
                len -= 1;
            },
            // Truncate.
            4 => len = r.uintAtMost(usize, len),
            // Replace the byte at a random offset with a large n-bit-prefix
            // integer (n = 3..8 covers every QPACK representation). The top
            // 8-n representation bits are kept or, half the time, randomized.
            5 => if (len > 0) {
                const at = r.uintLessThan(usize, len);
                const n = r.intRangeAtMost(u4, 3, 8);
                const mask: u8 = @truncate((@as(u16, 1) << n) - 1);
                const v = if (r.boolean()) big_values[r.uintLessThan(usize, big_values.len)] else r.int(u64);
                var enc: [16]u8 = undefined;
                const enc_len = int.encode(&enc, n, v) catch unreachable;
                const top = if (r.boolean()) out[at] else r.int(u8);
                enc[0] |= top & ~mask;
                const extra = @min(enc_len - 1, out.len - len);
                std.mem.copyBackwards(u8, out[at + 1 + extra .. len + extra], out[at + 1 .. len]);
                @memcpy(out[at..][0 .. 1 + extra], enc[0 .. 1 + extra]);
                len += extra;
            },
            else => unreachable,
        }
    }
    return len;
}

test "corpus: QPACK parsers survive mutated seeds" {
    var prng = std.Random.DefaultPrng.init(0x9204);
    const r = prng.random();
    var buf: [512]u8 = undefined;

    for (seeds) |seed| {
        parseAll(seed);
        for (0..2000) |_| parseAll(buf[0..mutate(r, seed, &buf)]);
    }

    // Short random inputs.
    for (0..10000) |_| {
        const len = r.uintAtMost(usize, 48);
        r.bytes(buf[0..len]);
        parseAll(buf[0..len]);
    }
}
