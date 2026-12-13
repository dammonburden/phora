//! Small per-document cache for completed context requests. The store owns
//! every retained byte. A hit returns a private copy for the request, so
//! eviction and document closure cannot invalidate a caller's result.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const ContextCache = struct {
    const capacity = 4;
    const max_key = 8192;
    const max_bytes = 512 * 1024;

    pub const Revision = struct { parent: u64, view: u64 };
    pub const Hit = struct { payload: []const u8, limit: ?usize };
    const Record = struct {
        key: []const u8,
        revision: Revision,
        value: Hit,

        fn release(r: Record, a: Allocator) void {
            a.free(r.key);
            a.free(r.value.payload);
        }
    };

    mutex: std.Io.Mutex = .init,
    recent: [capacity]Record = undefined,
    count: usize = 0,
    bytes: usize = 0,

    pub fn deinit(self: *ContextCache, a: Allocator) void {
        while (self.count != 0) self.remove(a, self.count - 1);
    }

    /// The owning document identifies the resolved ID. Normalize only
    /// top-level key order and a context mode already selected by the caller.
    pub fn requestKey(a: Allocator, method: []const u8, params: std.json.Value, resolved_mode: ?[]const u8) !?[]const u8 {
        var buf: std.Io.Writer.Allocating = .init(a);
        defer buf.deinit();
        try buf.writer.writeAll(method);
        if (resolved_mode) |mode| {
            try buf.writer.writeByte(0);
            try buf.writer.writeAll(mode);
        }
        if (params == .object) {
            if (params.object.count() > 32) return null;
            var names: [32][]const u8 = undefined;
            var n: usize = 0;
            for (params.object.keys()) |name| {
                if (std.mem.eql(u8, name, "doc_id")) continue;
                if (resolved_mode != null and std.mem.eql(u8, name, "mode")) continue;
                names[n] = name;
                n += 1;
            }
            std.mem.sort([]const u8, names[0..n], {}, struct {
                fn less(_: void, x: []const u8, y: []const u8) bool {
                    return std.mem.lessThan(u8, x, y);
                }
            }.less);
            for (names[0..n]) |name| {
                try buf.writer.writeByte(0);
                try std.json.Stringify.value(name, .{}, &buf.writer);
                try buf.writer.writeByte(':');
                try std.json.Stringify.value(params.object.get(name).?, .{}, &buf.writer);
                if (buf.written().len > max_key) return null;
            }
        }
        return try buf.toOwnedSlice();
    }

    fn remove(self: *ContextCache, a: Allocator, i: usize) void {
        const old = self.recent[i];
        self.bytes -= old.key.len + old.value.payload.len;
        old.release(a);
        self.count -= 1;
        std.mem.copyForwards(Record, self.recent[i..self.count], self.recent[i + 1 .. self.count + 1]);
    }

    pub fn lookup(self: *ContextCache, io: std.Io, a: Allocator, key: []const u8, revision: Revision) ?Hit {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        for (self.recent[0..self.count], 0..) |rec, i| {
            if (!std.meta.eql(rec.revision, revision) or !std.mem.eql(u8, rec.key, key)) continue;
            const copy = a.dupe(u8, rec.value.payload) catch return null;
            std.mem.copyBackwards(Record, self.recent[1 .. i + 1], self.recent[0..i]);
            self.recent[0] = rec;
            return .{ .payload = copy, .limit = rec.value.limit };
        }
        return null;
    }

    pub fn remember(self: *ContextCache, io: std.Io, a: Allocator, key: []const u8, revision: Revision, value: Hit) void {
        const size = key.len +| value.payload.len;
        if (key.len > max_key or size > max_bytes) return;
        const k = a.dupe(u8, key) catch return;
        const payload = a.dupe(u8, value.payload) catch {
            a.free(k);
            return;
        };
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        var i = self.count;
        while (i > 0) {
            i -= 1;
            const rec = self.recent[i];
            if (!std.meta.eql(rec.revision, revision) or std.mem.eql(u8, rec.key, key)) self.remove(a, i);
        }
        while (self.count == capacity or self.bytes + size > max_bytes) self.remove(a, self.count - 1);
        std.mem.copyBackwards(Record, self.recent[1 .. self.count + 1], self.recent[0..self.count]);
        self.recent[0] = .{ .key = k, .revision = revision, .value = .{ .payload = payload, .limit = value.limit } };
        self.count += 1;
        self.bytes += size;
    }
};

test "context cache owns records and hit copies, evicts least recent and checks both revisions" {
    const t = std.testing;
    var cache: ContextCache = .{};
    defer cache.deinit(t.allocator);
    const rev = ContextCache.Revision{ .parent = 2, .view = 3 };
    for ([_][]const u8{ "a", "b", "c", "d" }) |k| cache.remember(t.io, t.allocator, k, rev, .{ .payload = k, .limit = 47 });
    const hit = cache.lookup(t.io, t.allocator, "a", rev).?;
    defer t.allocator.free(hit.payload);
    cache.remember(t.io, t.allocator, "e", rev, .{ .payload = "e", .limit = null });
    try t.expect(cache.lookup(t.io, t.allocator, "b", rev) == null);
    try t.expect(cache.lookup(t.io, t.allocator, "a", .{ .parent = 3, .view = 3 }) == null);
    try t.expect(cache.lookup(t.io, t.allocator, "a", .{ .parent = 2, .view = 4 }) == null);
    cache.remember(t.io, t.allocator, "a", rev, .{ .payload = "replace", .limit = null });
    try t.expectEqualStrings("a", hit.payload);
    try t.expectEqual(@as(?usize, 47), hit.limit);
    try t.expectEqual(@as(usize, 4), cache.count);
}
