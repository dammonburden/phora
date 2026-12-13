// Phora cross-reference tracker.

const std = @import("std");
const types = @import("../types.zig");
const Xref = types.Xref;
const Allocator = std.mem.Allocator;

/// Two contiguous views of the same edges. A linear sweep only writes the
/// source stream. The reserved reverse buffer doubles as sorting workspace.
/// Every query borrows a slice valid until the next mutation or deinit.
/// Writers need exclusive access. Finalized readers never take a lock.
pub const XrefTracker = struct {
    allocator: Allocator,
    io: std.Io,
    buffers: ?*Buffers = null,
    sorted_finalized: bool = false,

    const Buffers = struct {
        by_source: std.ArrayList(Xref) = .empty,
        by_target: std.ArrayList(Xref) = .empty,
        ordered_source: bool = true,
        indexed: bool = false,
        lazy_lock: std.Io.Mutex = .init,

        /// Reserve both views before changing either length. This also makes
        /// pre-finalization point and range queries infallible, including OOM.
        fn reserve(b: *Buffers, allocator: Allocator, additional: usize) !void {
            const total = std.math.add(usize, b.by_source.items.len, additional) catch return error.OutOfMemory;
            try b.by_source.ensureTotalCapacity(allocator, total);
            try b.by_target.ensureTotalCapacity(allocator, total);
        }

        /// After a query followed by more appends, the tail has only been
        /// written to by_source. Preserve the old order of equal targets.
        fn completeTarget(b: *Buffers) void {
            b.by_target.appendSliceAssumeCapacity(b.by_source.items[b.by_target.items.len..]);
        }

        fn sortByTarget(_: void, lhs: Xref, rhs: Xref) bool {
            return lhs.to < rhs.to;
        }

        fn sortBySource(_: void, lhs: Xref, rhs: Xref) bool {
            return lhs.from < rhs.from;
        }

        fn build(b: *Buffers, allocator: ?Allocator) !void {
            if (b.indexed) return;
            const src = b.by_source.items;

            // Build the reverse view before sorting the source. Both views
            // then preserve insertion order for equal keys, even when callers
            // supplied addresses out of order.
            if (b.by_target.items.len == 0 and src.len >= 1024 and allocator != null) {
                const dst = b.by_target.allocatedSlice()[0..src.len];
                try radixByTarget(allocator.?, src, dst);
                b.by_target.items.len = src.len;
            } else {
                b.completeTarget();
                std.mem.sort(Xref, b.by_target.items, {}, sortByTarget);
            }
            if (!b.ordered_source) std.mem.sort(Xref, src, {}, sortBySource);
            b.ordered_source = true;
            b.indexed = true;
        }

        /// Give excess pages back when the allocator can shrink in place.
        /// Never make another full copy just to reclaim spare capacity.
        fn trim(b: *Buffers, allocator: Allocator) void {
            const n = b.by_source.items.len;
            if (n == 0) return;
            for ([_]*std.ArrayList(Xref){ &b.by_source, &b.by_target }) |list| {
                if (list.capacity > n and allocator.resize(list.allocatedSlice(), n)) list.capacity = n;
            }
        }

        fn buildInfallible(b: *Buffers, allocator: Allocator) void {
            // Without histogram memory, a stable in-place sort still returns
            // the complete index, including all duplicates.
            b.build(allocator) catch b.build(null) catch unreachable;
        }
    };

    pub fn init(allocator: Allocator, io: std.Io) XrefTracker {
        return .{ .allocator = allocator, .io = io };
    }

    pub fn deinit(self: *XrefTracker) void {
        if (self.buffers) |b| {
            b.by_source.deinit(self.allocator);
            b.by_target.deinit(self.allocator);
            self.allocator.destroy(b);
        }
        self.buffers = null;
        self.sorted_finalized = false;
    }

    fn storage(self: *XrefTracker) !*Buffers {
        if (self.buffers) |b| return b;
        const b = try self.allocator.create(Buffers);
        b.* = .{};
        self.buffers = b;
        return b;
    }

    pub fn addXref(self: *XrefTracker, from: u64, to: u64, xref_type: types.XrefType) !void {
        const b = try self.storage();
        const n = b.by_source.items.len;
        if (n == b.by_source.capacity or n == b.by_target.capacity) try b.reserve(self.allocator, 1);
        if (n > 0 and from < b.by_source.items[n - 1].from) b.ordered_source = false;
        b.by_source.appendAssumeCapacity(.{ .from = from, .to = to, .xref_type = xref_type });
        b.indexed = false;
        self.sorted_finalized = false;
    }

    /// Append without consuming the other tracker. Copy a previously indexed
    /// target prefix separately, since the corresponding source order may differ.
    pub fn mergeFrom(self: *XrefTracker, other: *const XrefTracker) !void {
        const incoming = other.buffers orelse return;
        const n = incoming.by_source.items.len;
        if (n == 0) return;

        const b = try self.storage();
        try b.reserve(self.allocator, n);
        if (incoming.by_target.items.len != 0) {
            b.completeTarget();
            b.by_target.appendSliceAssumeCapacity(incoming.by_target.items);
        }
        const old = b.by_source.items;
        if (!incoming.ordered_source or (old.len != 0 and old[old.len - 1].from > incoming.by_source.items[0].from))
            b.ordered_source = false;
        b.by_source.appendSliceAssumeCapacity(incoming.by_source.items);
        b.indexed = old.len == 0 and incoming.indexed;
        self.sorted_finalized = false;
    }

    /// Consume a result during load. The usual empty, same-allocator case
    /// transfers both views in O(1) and preserves the completed indexes.
    /// On error neither tracker loses any edges.
    pub fn mergeOwned(self: *XrefTracker, other: *XrefTracker) !void {
        if (self == other) return;
        if (self.count() == 0 and sameAllocator(self.allocator, other.allocator)) {
            self.deinit();
            self.buffers = other.buffers;
            self.sorted_finalized = other.sorted_finalized;
            other.buffers = null;
            other.sorted_finalized = false;
        } else {
            try self.mergeFrom(other);
            other.deinit();
        }
    }

    pub fn finalizeChecked(self: *XrefTracker) !void {
        if (self.sorted_finalized) return;
        if (self.buffers) |b| {
            try b.build(self.allocator);
            b.trim(self.allocator);
        }
        self.sorted_finalized = true;
    }

    pub fn finalize(self: *XrefTracker) void {
        if (self.sorted_finalized) return;
        if (self.buffers) |b| {
            b.buildInfallible(self.allocator);
            b.trim(self.allocator);
        }
        self.sorted_finalized = true;
    }

    fn view(self: *const XrefTracker, comptime source: bool) []const Xref {
        const b = self.buffers orelse return &.{};
        if (!self.sorted_finalized) {
            b.lazy_lock.lockUncancelable(self.io);
            defer b.lazy_lock.unlock(self.io);
            if (!source or !b.ordered_source) b.buildInfallible(self.allocator);
        }
        return if (source) b.by_source.items else b.by_target.items;
    }

    pub fn all(self: *const XrefTracker) []const Xref {
        return self.view(true);
    }

    pub fn count(self: *const XrefTracker) usize {
        return if (self.buffers) |b| b.by_source.items.len else 0;
    }

    pub fn getRefsFrom(self: *const XrefTracker, address: u64) []const Xref {
        return matching(self.view(true), address, true);
    }

    pub fn getRefsTo(self: *const XrefTracker, address: u64) []const Xref {
        return matching(self.view(false), address, false);
    }

    pub fn getXrefs(
        self: *const XrefTracker,
        address: u64,
        direction: types.XrefDirection,
    ) struct { from: []const Xref, to: []const Xref } {
        return switch (direction) {
            .forward => .{ .from = self.getRefsFrom(address), .to = &.{} },
            .backward => .{ .from = &.{}, .to = self.getRefsTo(address) },
            .bidirectional => .{ .from = self.getRefsFrom(address), .to = self.getRefsTo(address) },
        };
    }

    /// Both endpoints are binary searches, even for a very large range.
    pub fn getRefsFromRange(self: *const XrefTracker, start: u64, end: u64) []const Xref {
        if (end <= start) return &.{};
        const refs = self.all();
        const lo = lowerBound(refs, start, true);
        return below(refs[lo..], end, true);
    }

    pub const CallTargets = struct {
        pending: []const Xref,
        previous: ?u64 = null,

        pub fn next(self: *CallTargets) ?u64 {
            while (self.pending.len > 0) {
                const ref = self.pending[0];
                self.pending = self.pending[1..];
                if (ref.xref_type != .call or ref.to == self.previous) continue;
                self.previous = ref.to;
                return ref.to;
            }
            return null;
        }
    };

    /// The reverse view already groups targets in ascending order. Procedure
    /// detection streams this view once without building an extra target set.
    pub fn callTargets(self: *const XrefTracker) CallTargets {
        return .{ .pending = self.view(false) };
    }

    pub fn getCallTargets(self: *const XrefTracker, allocator: Allocator) ![]u64 {
        var targets: std.ArrayList(u64) = .empty;
        errdefer targets.deinit(allocator);
        var it = self.callTargets();
        while (it.next()) |target| try targets.append(allocator, target);
        return targets.toOwnedSlice(allocator);
    }
};

fn sameAllocator(a: Allocator, b: Allocator) bool {
    if (a.vtable != b.vtable) return false;
    // Zig's stateless heaps leave Allocator.ptr undefined. Only compare
    // context pointers on stateful heaps, such as distinct document arenas.
    if (a.vtable == &std.heap.PageAllocator.vtable or a.vtable == &std.heap.SmpAllocator.vtable) return true;
    if (@import("builtin").link_libc and a.vtable == std.heap.c_allocator.vtable) return true;
    return a.ptr == b.ptr;
}

fn lowerBound(refs: []const Xref, address: u64, comptime source: bool) usize {
    var lo: usize = 0;
    var hi = refs.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const value = if (source) refs[mid].from else refs[mid].to;
        if (value < address) lo = mid + 1 else hi = mid;
    }
    return lo;
}

/// Short spans are common, so check a few nearby entries before doing a
/// second binary search. Counts stay logarithmic for high-fan-in targets.
fn below(refs: []const Xref, limit: u64, comptime source: bool) []const Xref {
    const prefix = @min(8, refs.len);
    for (refs[0..prefix], 0..) |ref, i| {
        if ((if (source) ref.from else ref.to) >= limit) return refs[0..i];
    }
    return refs[0 .. prefix + lowerBound(refs[prefix..], limit, source)];
}

fn matching(refs: []const Xref, address: u64, comptime source: bool) []const Xref {
    const tail = refs[lowerBound(refs, address, source)..];
    if (address == std.math.maxInt(u64)) return tail;
    return below(tail, address + 1, source);
}

/// Stable least-significant-byte radix sort. Until the final gather, the
/// destination's two address fields hold alternating permutations of source
/// indices. This avoids allocating another edge buffer. Uniform address bytes
/// require no pass, which is common in images with a single address base.
fn radixByTarget(allocator: Allocator, src: []const Xref, dst: []Xref) !void {
    const counts = try allocator.create([8][256]usize);
    defer allocator.destroy(counts);
    counts.* = @splat(@splat(0));
    for (src, dst, 0..) |ref, *slot, i| {
        slot.from = i;
        inline for (0..8) |byte| {
            const digit: u8 = @truncate(ref.to >> (8 * byte));
            counts[byte][digit] += 1;
        }
    }

    var in_from = true;
    for (counts, 0..) |*hist, byte| {
        const shift: u6 = @intCast(byte * 8);
        const first: u8 = @truncate(src[0].to >> shift);
        if (hist[first] == src.len) continue;
        var start: usize = 0;
        for (hist) |*bin| {
            const n = bin.*;
            bin.* = start;
            start += n;
        }
        for (dst) |*slot| {
            const i = if (in_from) slot.from else slot.to;
            const digit: u8 = @truncate(src[@intCast(i)].to >> shift);
            const pos = hist[digit];
            if (in_from) dst[pos].to = i else dst[pos].from = i;
            hist[digit] += 1;
        }
        in_from = !in_from;
    }
    for (dst) |*slot| slot.* = src[@intCast(if (in_from) slot.from else slot.to)];
}

// ============================================================================
// Tests
// ============================================================================

test "add and retrieve xrefs" {
    const allocator = std.testing.allocator;
    var tracker = XrefTracker.init(allocator, std.testing.io);
    defer tracker.deinit();

    try tracker.addXref(0x1000, 0x2000, .call);
    try tracker.addXref(0x1004, 0x3000, .jump);
    try tracker.addXref(0x1008, 0x2000, .call);

    // From 0x1000 should have 1 xref
    const from_1000 = tracker.getRefsFrom(0x1000);
    try std.testing.expectEqual(@as(usize, 1), from_1000.len);
    try std.testing.expectEqual(@as(u64, 0x2000), from_1000[0].to);

    // To 0x2000 should have 2 xrefs (from 0x1000 and 0x1008)
    const to_2000 = tracker.getRefsTo(0x2000);
    try std.testing.expectEqual(@as(usize, 2), to_2000.len);

    try std.testing.expectEqual(@as(usize, 3), tracker.count());
}

test "get call targets" {
    const allocator = std.testing.allocator;
    var tracker = XrefTracker.init(allocator, std.testing.io);
    defer tracker.deinit();

    try tracker.addXref(0x1000, 0x2000, .call);
    try tracker.addXref(0x1004, 0x3000, .jump);
    try tracker.addXref(0x1008, 0x2000, .call);
    try tracker.addXref(0x100C, 0x4000, .call);

    const targets = try tracker.getCallTargets(allocator);
    defer allocator.free(targets);

    // Should have 2 unique call targets: 0x2000 and 0x4000
    try std.testing.expectEqual(@as(usize, 2), targets.len);
}

test "empty xref lookup" {
    const allocator = std.testing.allocator;
    var tracker = XrefTracker.init(allocator, std.testing.io);
    defer tracker.deinit();

    const from = tracker.getRefsFrom(0xDEAD);
    try std.testing.expectEqual(@as(usize, 0), from.len);
}

test "bidirectional xref query" {
    const allocator = std.testing.allocator;
    var tracker = XrefTracker.init(allocator, std.testing.io);
    defer tracker.deinit();

    try tracker.addXref(0x1000, 0x2000, .call);
    try tracker.addXref(0x3000, 0x2000, .data_read);

    const result = tracker.getXrefs(0x2000, .bidirectional);
    try std.testing.expectEqual(@as(usize, 0), result.from.len); // 0x2000 doesn't reference anything
    try std.testing.expectEqual(@as(usize, 2), result.to.len); // 0x2000 is referenced by 2 xrefs
}

test "large xref merge preserves existing references and range index" {
    var source = XrefTracker.init(std.testing.allocator, std.testing.io);
    defer source.deinit();
    var dest = XrefTracker.init(std.testing.allocator, std.testing.io);
    defer dest.deinit();
    try dest.addXref(0x1000, 0x8000, .data_read);
    dest.finalize();
    for (0..20000) |i| {
        try source.addXref(0x1000 + i * 4, 0x8000 + (i % 257) * 4, .call);
    }
    try dest.mergeFrom(&source);
    try std.testing.expect(!dest.sorted_finalized);
    try std.testing.expectEqual(@as(usize, 20001), dest.count());
    try std.testing.expectEqual(@as(usize, 2), dest.getRefsFrom(0x1000).len);
    try std.testing.expectEqual(types.XrefType.data_read, dest.getRefsFrom(0x1000)[0].xref_type);
    try std.testing.expectEqual(@as(usize, 79), dest.getRefsTo(0x8000).len);
    dest.finalize();
    try std.testing.expectEqual(@as(usize, 2), dest.getRefsFromRange(0x1000, 0x1004).len);
    try std.testing.expectEqual(@as(usize, 20000), source.count());
}

test "xref queries before and after finalization include duplicates and boundary addresses" {
    const t = std.testing;
    var tracker = XrefTracker.init(t.allocator, t.io);
    defer tracker.deinit();
    const last = std.math.maxInt(u64);
    tracker.finalize();
    try tracker.addXref(last, 0, .call);
    try tracker.addXref(0, last, .data_read);
    try tracker.addXref(0, 0, .jump);
    try tracker.addXref(last, 0, .call);
    try t.expectEqual(@as(usize, 2), tracker.getRefsFromRange(0, last).len);
    try t.expectEqual(@as(usize, 0), tracker.getRefsFromRange(0, 0).len);
    try t.expectEqual(@as(usize, 0), tracker.getRefsFromRange(last, 1).len);
    const both = tracker.getXrefs(0, .bidirectional);
    try t.expectEqual(@as(usize, 2), both.from.len);
    try t.expectEqual(@as(usize, 3), both.to.len);
    try t.expectEqual(@as(u64, last), both.from[0].to);
    try t.expectEqual(@as(u64, last), both.to[0].from);
    try t.expectEqual(@as(u64, 0), both.to[1].from);
    try t.expectEqual(@as(u64, last), both.to[2].from);
    try tracker.finalizeChecked();
    try tracker.addXref(1, last, .call);
    try tracker.addXref(0, last, .call);
    try t.expect(!tracker.sorted_finalized);
    try t.expectEqual(@as(usize, 4), tracker.getRefsFromRange(0, 2).len);
    tracker.finalize();
    tracker.finalize();
    try t.expectEqual(@as(usize, 2), tracker.getRefsFrom(last).len);
    try t.expectEqual(@as(usize, 3), tracker.getRefsTo(last).len);
    try t.expectEqual(@as(u64, 1), tracker.getRefsTo(last)[1].from);
    const calls = try tracker.getCallTargets(t.allocator);
    defer t.allocator.free(calls);
    try t.expectEqualSlices(u64, &.{ 0, last }, calls);
}

test "xref radix and source indexes match stable sorts for unordered full-width addresses" {
    const t = std.testing;
    const n = 4097;
    const input = try t.allocator.alloc(Xref, n);
    defer t.allocator.free(input);
    const expected = try t.allocator.alloc(Xref, n);
    defer t.allocator.free(expected);
    const kinds = std.enums.values(types.XrefType);
    for ([_]u64{ 0, 0xff, 0xff00ff00ff, std.math.maxInt(u64) }) |mask| {
        var tracker = XrefTracker.init(t.allocator, t.io);
        defer tracker.deinit();
        for (input, 0..) |*ref, i| {
            const from = @as(u64, i % 173) *% 0xa790_9a1b_45d5_cc73;
            const to = 0xbad0_1234_5678_9abc ^ ((@as(u64, i % 383) *% 0xc9e3_775d_6427_b63b) & mask);
            ref.* = .{ .from = from, .to = to, .xref_type = kinds[i % kinds.len] };
            try tracker.addXref(from, to, ref.xref_type);
        }
        try tracker.finalizeChecked();
        @memcpy(expected, input);
        std.mem.sort(Xref, expected, {}, XrefTracker.Buffers.sortBySource);
        try t.expectEqualSlices(Xref, expected, tracker.all());
        @memcpy(expected, input);
        std.mem.sort(Xref, expected, {}, XrefTracker.Buffers.sortByTarget);
        try t.expectEqualSlices(Xref, expected, tracker.view(false));
        var start: usize = 0;
        while (start < expected.len) {
            const key = expected[start].to;
            var end = start + 1;
            while (end < expected.len and expected[end].to == key) end += 1;
            try t.expectEqualSlices(Xref, expected[start..end], tracker.getRefsTo(key));
            start = end;
        }
    }
}

test "xref transfer moves both finalized buffers and merge keeps pending tails in order" {
    const t = std.testing;
    var a = XrefTracker.init(t.allocator, t.io);
    defer a.deinit();
    var b = XrefTracker.init(t.allocator, t.io);
    defer b.deinit();
    try a.addXref(3, 7, .call);
    try a.addXref(1, 7, .jump);
    try a.finalizeChecked();
    const from_ptr = a.all().ptr;
    const to_ptr = a.getRefsTo(7).ptr;
    try b.mergeOwned(&a);
    try t.expect(b.sorted_finalized);
    try t.expectEqual(@as(usize, 0), a.count());
    try t.expect(b.all().ptr == from_ptr and b.getRefsTo(7).ptr == to_ptr);
    try b.addXref(2, 7, .call);
    try a.addXref(9, 7, .data_read);
    try a.addXref(2, 7, .data_write);
    a.finalize();
    try a.addXref(1, 7, .string_ref);
    try b.mergeFrom(&a);
    try t.expectEqual(@as(usize, 3), a.count());
    const merged = b.getRefsTo(7);
    const sources = [_]u64{ 3, 1, 2, 9, 2, 1 };
    try t.expectEqual(sources.len, merged.len);
    for (merged, sources) |ref, expected| try t.expectEqual(expected, ref.from);
    try t.expectEqual(types.XrefType.jump, b.getRefsFrom(1)[0].xref_type);
    try t.expectEqual(types.XrefType.string_ref, b.getRefsFrom(1)[1].xref_type);
    try b.mergeOwned(&a);
    try t.expectEqual(@as(usize, 0), a.count());
    try t.expectEqual(@as(usize, 9), b.getRefsTo(7).len);
    try b.mergeFrom(&b);
    try t.expectEqual(@as(usize, 18), b.getRefsTo(7).len);
}

fn allocationTest(allocator: Allocator) !void {
    var a = XrefTracker.init(allocator, std.testing.io);
    defer a.deinit();
    var b = XrefTracker.init(allocator, std.testing.io);
    defer b.deinit();
    for (0..1061) |i| try a.addXref(i, i % 47, .call);
    try a.finalizeChecked();
    try b.addXref(7, 11, .jump);
    try b.mergeFrom(&a);
    try b.finalizeChecked();
    const calls = try b.getCallTargets(allocator);
    defer allocator.free(calls);
    try std.testing.expectEqual(@as(usize, 47), calls.len);
}

test "xref allocation failures release all edge buffers and histogram memory" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationTest, .{});
}

test "xref failures preserve both indexes, allow retry, and support infallible reads" {
    const t = std.testing;
    var failing = t.FailingAllocator.init(t.allocator, .{});
    var src = XrefTracker.init(failing.allocator(), t.io);
    defer src.deinit();
    for (0..2048) |i| try src.addXref(i, (2047 - i) % 16, .call);
    failing.fail_index = failing.alloc_index;
    try t.expectError(error.OutOfMemory, src.finalizeChecked());
    try t.expect(!src.sorted_finalized);
    try t.expectEqual(@as(usize, 128), src.getRefsTo(0).len);
    try t.expectEqual(@as(u64, 15), src.getRefsTo(0)[0].from);
    try src.finalizeChecked();

    failing.fail_index = std.math.maxInt(usize);
    var dest = XrefTracker.init(failing.allocator(), t.io);
    defer dest.deinit();
    try dest.addXref(1, 8, .jump);
    dest.finalize();
    // Reserve the source view, then fail the second allocation.
    failing.resize_fail_index = failing.resize_index;
    failing.fail_index = failing.alloc_index + 1;
    try t.expectError(error.OutOfMemory, dest.mergeOwned(&src));
    try t.expect(dest.sorted_finalized);
    try t.expectEqual(@as(usize, 1), dest.count());
    try t.expectEqual(@as(usize, 1), dest.getRefsTo(8).len);
    try t.expectEqual(@as(usize, 2048), src.count());
    failing.fail_index = std.math.maxInt(usize);
    try dest.mergeOwned(&src);
    try t.expectEqual(@as(usize, 129), dest.getRefsTo(8).len);
    try t.expectEqual(@as(usize, 0), src.count());
}

test "xref million-edge sweep uses bounded allocations and preserves every target" {
    const t = std.testing;
    const n = 1 << 20;
    const base = 0x1_0000_0000;
    var memory = t.FailingAllocator.init(std.heap.page_allocator, .{});
    var tracker = XrefTracker.init(memory.allocator(), t.io);
    defer tracker.deinit();
    for (0..n) |i| {
        const index = (i *% 0x9e37_79b1) & (n - 1);
        try tracker.addXref(base + i * 4, base + index * 4, .call);
    }
    try tracker.finalizeChecked();
    const b = tracker.buffers.?;
    const storage_bytes = @sizeOf(XrefTracker.Buffers) + @sizeOf(Xref) * (b.by_source.capacity + b.by_target.capacity);
    try t.expectEqual(storage_bytes, memory.allocated_bytes - memory.freed_bytes);
    try t.expect(memory.allocations < 96);
    try t.expectEqual(@as(usize, n), tracker.count());
    const by_target = tracker.view(false);
    for (by_target, 0..) |ref, i| {
        try t.expectEqual(@as(u64, base + i * 4), ref.to);
        try t.expectEqual(@as(u64, i), (((ref.from - base) / 4) *% 0x9e37_79b1) & (n - 1));
    }
    try t.expectEqual(@as(usize, n - 1), tracker.getRefsFromRange(base + 4, base + n * 4).len);
    const allocs = memory.allocations;
    tracker.finalize();
    try t.expectEqual(allocs, memory.allocations);
    tracker.deinit();
    try t.expectEqual(memory.allocated_bytes, memory.freed_bytes);
}

test "xref ownership distinguishes separate allocator contexts and accepts stateless heaps" {
    const t = std.testing;
    var left = t.FailingAllocator.init(t.allocator, .{});
    var right = t.FailingAllocator.init(t.allocator, .{ .fail_index = 0 });
    var source = XrefTracker.init(left.allocator(), t.io);
    defer source.deinit();
    var dest = XrefTracker.init(right.allocator(), t.io);
    defer dest.deinit();
    try source.addXref(2, 4, .call);
    try source.finalizeChecked();
    try t.expectError(error.OutOfMemory, dest.mergeOwned(&source));
    try t.expectEqual(@as(usize, 1), source.count());
    try t.expectEqual(@as(usize, 0), dest.count());
    right.fail_index = std.math.maxInt(usize);
    try dest.mergeOwned(&source);
    try t.expectEqual(@as(usize, 0), source.count());
    try t.expectEqual(@as(usize, 1), dest.getRefsTo(4).len);
    try t.expectEqual(left.allocated_bytes, left.freed_bytes);

    var first = XrefTracker.init(std.heap.page_allocator, t.io);
    defer first.deinit();
    var second = XrefTracker.init(std.heap.page_allocator, t.io);
    defer second.deinit();
    try first.addXref(7, 11, .call);
    first.finalize();
    const original = first.buffers;
    try second.mergeOwned(&first);
    try t.expect(second.buffers == original);
    try t.expect(first.buffers == null);
}
