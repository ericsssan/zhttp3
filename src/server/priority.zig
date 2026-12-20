// RFC 9218 priority parameters, carried in an RFC 8941 Dictionary.
const std = @import("std");

pub const Priority = struct {
    urgency: u3 = 3,
    incremental: bool = false,

    /// Parse one complete Priority dictionary. An empty dictionary uses defaults.
    pub fn parse(value: []const u8) Invalid!Priority {
        var result: Priority = .{};
        if (std.mem.trimStart(u8, value, " ").len != 0) try parseLine(value, &result);
        return result;
    }
};

const BareItem = union(enum) {
    integer: i64,
    boolean: bool,
    other,
};

const Invalid = error{InvalidPriority};

/// Parse a field line at a dictionary member boundary. Update only the
/// recognized keys, with the last occurrence of each key taking precedence.
pub fn parseLine(line: []const u8, priority: *Priority) Invalid!void {
    var parser: Parser = .{ .rest = std.mem.trimStart(u8, line, " ") };
    while (true) {
        const key = try parser.key();
        const value: BareItem = if (parser.take('=')) try parser.member() else .{ .boolean = true };
        try parser.parameters();

        if (std.mem.eql(u8, key, "u")) {
            priority.urgency = switch (value) {
                .integer => |n| std.math.cast(u3, n) orelse 3,
                else => 3,
            };
        } else if (std.mem.eql(u8, key, "i")) {
            priority.incremental = value == .boolean and value.boolean;
        }

        parser.skipOws();
        if (parser.rest.len == 0) return;
        if (!parser.take(',')) return error.InvalidPriority;
        parser.skipOws();
    }
}

const Parser = struct {
    rest: []const u8,

    fn peek(self: Parser) u8 {
        return if (self.rest.len == 0) 0 else self.rest[0];
    }

    fn take(self: *Parser, expected: u8) bool {
        if (self.rest.len == 0 or self.rest[0] != expected) return false;
        self.rest = self.rest[1..];
        return true;
    }

    fn skipOws(self: *Parser) void {
        self.rest = std.mem.trimStart(u8, self.rest, " \t");
    }

    fn key(self: *Parser) Invalid![]const u8 {
        const start = self.rest;
        switch (self.peek()) {
            'a'...'z', '*' => self.rest = self.rest[1..],
            else => return error.InvalidPriority,
        }
        while (true) {
            switch (self.peek()) {
                'a'...'z', '0'...'9', '_', '-', '.', '*' => self.rest = self.rest[1..],
                else => return start[0 .. start.len - self.rest.len],
            }
        }
    }

    fn parameters(self: *Parser) Invalid!void {
        while (self.take(';')) {
            self.rest = std.mem.trimStart(u8, self.rest, " ");
            _ = try self.key();
            if (self.take('=')) _ = try self.bareItem();
        }
    }

    fn member(self: *Parser) Invalid!BareItem {
        if (!self.take('(')) return self.bareItem();
        while (true) {
            self.rest = std.mem.trimStart(u8, self.rest, " ");
            if (self.take(')')) return .other;
            _ = try self.bareItem();
            try self.parameters();
            if (self.peek() != ' ' and self.peek() != ')') return error.InvalidPriority;
        }
    }

    fn bareItem(self: *Parser) Invalid!BareItem {
        return switch (self.peek()) {
            '-', '0'...'9' => self.number(),
            '"' => self.string(),
            ':' => self.bytes(),
            '?' => blk: {
                self.rest = self.rest[1..];
                if (self.take('1')) break :blk .{ .boolean = true };
                if (self.take('0')) break :blk .{ .boolean = false };
                return error.InvalidPriority;
            },
            'A'...'Z', 'a'...'z', '*' => blk: {
                while (true) {
                    switch (self.peek()) {
                        'A'...'Z', 'a'...'z', '0'...'9', '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~', ':', '/' => self.rest = self.rest[1..],
                        else => break :blk .other,
                    }
                }
            },
            else => error.InvalidPriority,
        };
    }

    fn number(self: *Parser) Invalid!BareItem {
        const start = self.rest;
        const negative = self.take('-');
        const integer = self.digits();
        if (integer.len == 0 or integer.len > 15) return error.InvalidPriority;
        if (self.take('.')) {
            const fraction = self.digits();
            if (integer.len > 12 or fraction.len == 0 or fraction.len > 3) return error.InvalidPriority;
            return .other;
        }
        return .{ .integer = std.fmt.parseInt(i64, start[0 .. integer.len + @intFromBool(negative)], 10) catch unreachable };
    }

    fn digits(self: *Parser) []const u8 {
        const start = self.rest;
        while (std.ascii.isDigit(self.peek())) self.rest = self.rest[1..];
        return start[0 .. start.len - self.rest.len];
    }

    fn string(self: *Parser) Invalid!BareItem {
        self.rest = self.rest[1..];
        while (self.rest.len != 0) {
            const byte = self.rest[0];
            self.rest = self.rest[1..];
            switch (byte) {
                '"' => return .other,
                '\\' => if (!self.take('"') and !self.take('\\')) return error.InvalidPriority,
                0x20...0x21, 0x23...0x5b, 0x5d...0x7e => {},
                else => return error.InvalidPriority,
            }
        }
        return error.InvalidPriority;
    }

    fn bytes(self: *Parser) Invalid!BareItem {
        self.rest = self.rest[1..];
        const start = self.rest;
        while (std.ascii.isAlphanumeric(self.peek()) or self.peek() == '+' or self.peek() == '/') {
            self.rest = self.rest[1..];
        }
        // Validate Base64 without allocating or decoding a value we discard.
        const remainder = (start.len - self.rest.len) % 4;
        const max_padding = (4 - remainder) % 4;
        var padding: usize = 0;
        while (self.take('=')) padding += 1;
        if (remainder == 1 or padding > max_padding) return error.InvalidPriority;
        if (!self.take(':')) return error.InvalidPriority;
        return .other;
    }
};
