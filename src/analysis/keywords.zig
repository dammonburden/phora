//! Compile the context planner's short ASCII keywords into a single scan.
//! Each input byte advances one state. Outputs are group bits, including
//! suffix matches, so several hints can share the same evidence.
const std = @import("std");

pub fn Matcher(comptime groups: anytype) type {
    if (groups.len > 8) @compileError("hint mask requires at most eight groups");
    const limits = comptime blk: {
        @setEvalBranchQuota(500000);
        var alphabet: [256]u8 = @splat(0);
        var width: usize = 1;
        var states: usize = 1;
        for (groups) |g| {
            for (g.keywords) |word| {
                if (word.len == 0) @compileError("empty keyword");
                states += word.len;
                for (word) |c| {
                    const lower = std.ascii.toLower(c);
                    if (alphabet[lower] != 0) continue;
                    alphabet[lower] = @intCast(width);
                    alphabet[std.ascii.toUpper(lower)] = @intCast(width);
                    width += 1;
                }
            }
        }
        if (states > 65535) @compileError("too many matcher states");
        break :blk .{ .alphabet = alphabet, .width = width, .states = states };
    };
    const Table = struct {
        edges: [limits.states][limits.width]u16 = @splat(@splat(0)),
        output: [limits.states]u8 = @splat(0),
    };
    const t = comptime blk: {
        @setEvalBranchQuota(500000);
        var table = Table{};
        var next: u16 = 1;
        for (groups, 0..) |g, i| {
            for (g.keywords) |word| {
                var node: u16 = 0;
                for (word) |c| {
                    const edge = &table.edges[node][limits.alphabet[c]];
                    if (edge.* == 0) {
                        edge.* = next;
                        next += 1;
                    }
                    node = edge.*;
                }
                table.output[node] |= @as(u8, 1) << @intCast(i);
            }
        }
        // Fill missing transitions from the longest suffix that is a prefix.
        // Breadth-first order makes every fallback row complete before use.
        var queue: [limits.states]u16 = undefined;
        var suffix: [limits.states]u16 = @splat(0);
        var head: usize = 0;
        var tail: usize = 0;
        for (table.edges[0]) |child| {
            if (child == 0) continue;
            queue[tail] = child;
            tail += 1;
        }
        while (head < tail) : (head += 1) {
            const node = queue[head];
            for (&table.edges[node], 0..) |*edge, col| {
                const fallback = table.edges[suffix[node]][col];
                if (edge.* == 0) {
                    edge.* = fallback;
                } else {
                    suffix[edge.*] = fallback;
                    table.output[edge.*] |= table.output[fallback];
                    queue[tail] = edge.*;
                    tail += 1;
                }
            }
        }
        break :blk table;
    };
    return struct {
        pub fn matches(value: []const u8) u8 {
            var state: u16 = 0;
            var mask: u8 = 0;
            for (value) |c| {
                state = t.edges[state][limits.alphabet[c]];
                mask |= t.output[state];
            }
            return mask;
        }
    };
}

test "one pass preserves overlapping ASCII matches and suffixes in arbitrary bytes" {
    const Spec = struct { keywords: []const []const u8 };
    const m = Matcher([_]Spec{
        .{ .keywords = &.{ "Beta", "get_bin", "str" } },
        .{ .keywords = &.{ "ETA", "tra", "bin" } },
        .{ .keywords = &.{ "ab", "Z", "!a" } },
    });
    const t = std.testing;
    try t.expectEqual(@as(u8, 3), m.matches("GET_bin"));
    try t.expectEqual(@as(u8, 7), m.matches("\x80bEtA\xffZ"));
    try t.expectEqual(@as(u8, 3), m.matches("strap"));
    try t.expectEqual(@as(u8, 0), m.matches("a\x00b"));
    try t.expectEqual(@as(u8, 0), m.matches(""));
    try t.expectEqual(@as(u8, 4), m.matches("!!A"));
}

/// Negative filter for many exact substring queries on one byte slice. A
/// literal cannot occur unless its adjacent byte pairs occur in the input.
/// Hash collisions only cause extra comparisons. Every hit is verified.
pub const BytePairs = struct {
    bytes: []const u8,
    seen: [4]u64 = @splat(0),

    fn hash(a: u8, b: u8) u8 {
        return (a *% 113) ^ (b *% 37);
    }

    pub fn init(bytes: []const u8) BytePairs {
        var pairs = BytePairs{ .bytes = bytes };
        if (bytes.len >= 2) {
            for (bytes[0 .. bytes.len - 1], bytes[1..]) |a, b| {
                const h = hash(a, b);
                pairs.seen[h >> 6] |= @as(u64, 1) << @truncate(h);
            }
        }
        return pairs;
    }

    pub inline fn contains(self: *const BytePairs, comptime word: []const u8) bool {
        @setEvalBranchQuota(50000);
        if (word.len < 2) return std.mem.find(u8, self.bytes, word) != null;
        const required = comptime init(word).seen;
        inline for (required, 0..) |mask, i| {
            if (mask != 0 and self.seen[i] & mask != mask) return false;
        }
        return std.mem.find(u8, self.bytes, word) != null;
    }
};

test "pair filter agrees with exact search for arbitrary input and collisions" {
    const words = [_][]const u8{ "", "\x00", "\x00\xff", "aa", "ABA", "case", "CASE", "longer than a short field" };
    var buf: [800]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(77);
    for (0..240) |n| {
        const bytes = buf[0..if (n < 40) n else buf.len];
        prng.random().bytes(bytes);
        inline for (words) |word| {
            if (n % 3 == 0 and bytes.len >= word.len) @memcpy(bytes[bytes.len - word.len ..], word);
            const scan = BytePairs.init(bytes);
            try std.testing.expectEqual(std.mem.find(u8, bytes, word) != null, scan.contains(word));
        }
    }
    const collision = BytePairs.init("AB\x00BA");
    try std.testing.expect(!collision.contains("ABA"));
}
