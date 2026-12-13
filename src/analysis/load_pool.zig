//! One pool per document store. Batch dispatch bounds the number of workers
//! across requests. Each actual load, including a single or background call,
//! acquires a ticket after deduplication and before allocating file data.
const std = @import("std");
const Io = std.Io;

pub const default_workers = 6;

/// PHORA_LOAD_WORKERS can reduce parallelism. Zero selects the serial path.
pub fn workerLimit(env: ?[]const u8) usize {
    const requested = if (env) |text|
        std.fmt.parseInt(usize, std.mem.trim(u8, text, " \t\r\n"), 10) catch default_workers
    else
        default_workers;
    return @max(1, @min(requested, default_workers, std.Thread.getCpuCount() catch 1));
}

/// Allow for per-file scratch and expansion into indexes and analysis data.
/// This is a concurrency estimate. The live footprint is sampled again for
/// every admission, including after a blocked load wakes up.
fn estimate(size: u64) u64 {
    return (32 * 1024 * 1024) +| (size *| 24);
}

pub const Pool = struct {
    limit: usize,
    footprint: *const fn () ?u64,
    mutex: Io.Mutex = .init,
    changed: Io.Condition = .init,
    workers: usize = 0,
    active: usize = 0,
    reserved: u64 = 0,
    exclusive: bool = false,
    next: usize = 0,
    turn: usize = 0,

    pub fn init(max_workers: usize, footprint: *const fn () ?u64) Pool {
        return .{
            .limit = std.math.clamp(max_workers, 1, default_workers),
            .footprint = footprint,
        };
    }

    /// May be transferred to a background worker. Release exactly once on
    /// completion, or on the submitting thread if launching that worker fails.
    pub const Ticket = struct {
        pool: *Pool,
        io: Io,
        bytes: u64,

        pub fn release(self: *Ticket) void {
            const pool = self.pool;
            const io = self.io;
            pool.mutex.lockUncancelable(io);
            defer pool.mutex.unlock(io);
            pool.active -= 1;
            pool.reserved -= self.bytes;
            pool.exclusive = false;
            self.* = undefined;
            pool.changed.broadcast(io);
        }
    };

    /// Pass null for an unknown expansion (e.g. archives) to run alone.
    /// Never wait while holding a store mutex or another ticket. One ticket
    /// covers the full load including any child documents it creates.
    pub fn acquire(self: *Pool, io: Io, budget: ?u64, file_size: ?u64) error{MemoryBudgetExceeded}!Ticket {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        // FIFO admission keeps a stream of small loads from starving a large
        // or exclusive one. Every exit advances the queue, even on refusal.
        const place = self.next;
        self.next +%= 1;
        defer {
            self.turn +%= 1;
            if (self.turn != self.next) self.changed.broadcast(io);
        }
        while (place != self.turn) self.changed.waitUncancelable(io, &self.mutex);
        while (true) {
            if (try self.admit(io, budget, file_size)) |ticket| return ticket;
            self.changed.waitUncancelable(io, &self.mutex);
        }
    }

    /// Optional background work must neither block nor jump the foreground queue.
    pub fn tryAcquire(self: *Pool, io: Io, budget: ?u64, file_size: ?u64) ?Ticket {
        if (!self.mutex.tryLock()) return null;
        defer self.mutex.unlock(io);
        if (self.turn != self.next) return null;
        return self.admit(io, budget, file_size) catch null;
    }

    /// Called with mutex held. Null means an active load can make room.
    fn admit(self: *Pool, io: Io, budget: ?u64, file_size: ?u64) error{MemoryBudgetExceeded}!?Ticket {
        if (self.active >= self.limit or self.exclusive) return null;
        var alone = file_size == null;
        var bytes: u64 = 0;
        if (budget) |cap| {
            const used = self.footprint();
            const remaining = cap -| (used orelse 0);
            const size = file_size orelse 0;
            if (size >= remaining) {
                // An in-flight load may release temporary memory. Wait
                // only when there is a guaranteed future wakeup.
                if (self.active != 0) return null;
                return error.MemoryBudgetExceeded;
            }
            bytes = estimate(size);
            // Preserve single-load behavior when an estimate exceeds the
            // available space or the platform lacks a footprint reading.
            alone = alone or used == null or bytes > remaining -| self.reserved;
        }
        if (alone and self.active != 0) return null;
        self.active += 1;
        self.reserved += bytes;
        self.exclusive = alone;
        return .{ .pool = self, .io = io, .bytes = bytes };
    }

    fn releaseWorkers(self: *Pool, io: Io, count: usize) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.workers -= count;
        self.changed.broadcast(io);
    }

    /// Invoke work(ctx, index) once per index and join all workers before
    /// returning. The callback owns its output slot and handles any errors.
    /// Batch dispatch is top-level only, outside all tickets and store locks.
    pub fn run(self: *Pool, io: Io, count: usize, ctx: anytype, comptime work: fn (@TypeOf(ctx), usize) void) void {
        if (count == 0) return;
        self.mutex.lockUncancelable(io);
        while (self.workers == self.limit) self.changed.waitUncancelable(io, &self.mutex);
        const team = @min(count, self.limit - self.workers);
        self.workers += team;
        self.mutex.unlock(io);

        const Shared = struct {
            next: std.atomic.Value(usize) = .init(0),
            pool: *Pool,
            io: Io,
            context: @TypeOf(ctx),
            len: usize,

            fn drain(s: *@This()) void {
                defer s.pool.releaseWorkers(s.io, 1);
                while (true) {
                    const i = s.next.fetchAdd(1, .monotonic);
                    if (i >= s.len) return;
                    work(s.context, i);
                }
            }
        };
        var shared = Shared{ .pool = self, .io = io, .context = ctx, .len = count };
        if (team == 1) return shared.drain();

        // Keep the caller in await so cancellation can reach a worker even
        // when every other worker is waiting for its memory reservation.
        var group: Io.Group = .init;
        var running: usize = 0;
        while (running < team) : (running += 1) {
            // Keep one queue on partial failure. Run on the caller if no
            // helper started. Never replay a completed index.
            group.concurrent(io, Shared.drain, .{&shared}) catch {
                self.releaseWorkers(io, team - @max(1, running));
                if (running == 0) return shared.drain();
                break;
            };
        }
        // Even on cancellation Group.await joins every task, so no callback
        // can outlive the caller's batch or the stack-backed queue.
        group.await(io) catch io.recancel();
    }
};

const testing = std.testing;
const mib = 1024 * 1024;

fn sample() ?u64 {
    return 16 * mib;
}

test "load worker limits support a comptime default and serial override" {
    const pool = comptime Pool.init(default_workers, sample);
    try testing.expectEqual(default_workers, pool.limit);
    try testing.expectEqual(1, workerLimit("0"));
    try testing.expectEqual(1, workerLimit(" 1 "));
    try testing.expectEqual(workerLimit(null), workerLimit("invalid"));
    try testing.expectEqual(workerLimit(null), workerLimit("100"));
    try testing.expect(workerLimit(null) <= default_workers);
    try testing.expectEqual(std.math.maxInt(u64), estimate(std.math.maxInt(u64)));
}

test "live footprint, outstanding reservations and worker count bound admissions" {
    var pool = Pool.init(3, sample);
    const io = testing.io;
    // Exactly two 56 MiB estimates fit beside a 16 MiB footprint.
    const cap = 128 * mib;
    var a = try pool.acquire(io, cap, mib);
    var b = pool.tryAcquire(io, cap, mib) orelse return error.TestUnexpectedResult;
    try testing.expect(pool.tryAcquire(io, cap, mib) == null);
    try testing.expect(pool.tryAcquire(io, cap, null) == null);
    a.release();
    var c = pool.tryAcquire(io, cap, mib) orelse return error.TestUnexpectedResult;
    b.release();
    c.release();
    try testing.expectEqual(0, pool.reserved);

    var tickets: [3]Pool.Ticket = undefined;
    for (&tickets) |*t| t.* = try pool.acquire(io, null, mib);
    try testing.expect(pool.tryAcquire(io, null, mib) == null);
    for (&tickets) |*t| t.release();
    try testing.expectEqual(0, pool.active);
}

test "low memory refuses impossible inputs and permits isolated loads" {
    var pool = Pool.init(4, sample);
    const io = testing.io;
    try testing.expectError(error.MemoryBudgetExceeded, pool.acquire(io, 16 * mib, 0));
    try testing.expectError(error.MemoryBudgetExceeded, pool.acquire(io, 17 * mib, mib));
    try testing.expect(pool.tryAcquire(io, 1, null) == null);
    var large = try pool.acquire(io, 32 * mib, mib);
    try testing.expect(pool.tryAcquire(io, 32 * mib, 0) == null);
    large.release();
    var archive = try pool.acquire(io, null, null);
    try testing.expect(pool.tryAcquire(io, null, 1) == null);
    archive.release();
    try testing.expectEqual(0, pool.active);
    try testing.expectEqual(pool.next, pool.turn);
}

test "with a budget but no footprint reading only one load can proceed" {
    const NoCounter = struct {
        fn read() ?u64 {
            return null;
        }
    };
    var pool = Pool.init(2, NoCounter.read);
    const io = testing.io;
    var first = try pool.acquire(io, 256 * mib, mib);
    try testing.expect(pool.tryAcquire(io, 256 * mib, mib) == null);
    first.release();
    var a = try pool.acquire(io, null, mib);
    var b = pool.tryAcquire(io, null, mib) orelse return error.TestUnexpectedResult;
    a.release();
    b.release();
}

test "waiting loads resample the footprint after a transferred ticket is released" {
    const Probe = struct {
        var checked: Io.Event = .unset;
        var used: std.atomic.Value(u64) = .init(0);

        fn read() ?u64 {
            const value = used.load(.acquire);
            checked.set(testing.io);
            return value;
        }

        fn finish(ticket: Pool.Ticket) void {
            var owned = ticket;
            checked.waitUncancelable(testing.io);
            used.store(64 * mib, .release);
            owned.release();
        }
    };
    var pool = Pool.init(2, Probe.read);
    const io = testing.io;
    var first = try pool.acquire(io, 64 * mib, mib);
    Probe.checked.reset();
    var future = io.concurrent(Probe.finish, .{first}) catch {
        first.release();
        return error.SkipZigTest;
    };
    defer future.await(io);
    try testing.expectError(error.MemoryBudgetExceeded, pool.acquire(io, 64 * mib, mib));
    try testing.expectEqual(0, pool.reserved);
    try testing.expectEqual(pool.next, pool.turn);
}

const BatchTest = struct {
    pool: *Pool,
    io: Io,
    hits: [257]std.atomic.Value(usize) = @splat(.init(0)),

    fn work(self: *BatchTest, index: usize) void {
        var ticket = self.pool.acquire(self.io, 128 * mib, mib) catch unreachable;
        defer ticket.release();
        _ = self.hits[index].fetchAdd(1, .monotonic);
    }

    fn run(self: *BatchTest) void {
        self.pool.run(self.io, self.hits.len, self, work);
    }

    fn verify(self: *BatchTest, expected: usize) !void {
        for (&self.hits) |*value| try testing.expectEqual(expected, value.load(.monotonic));
        try testing.expectEqual(0, self.pool.active);
        try testing.expectEqual(0, self.pool.workers);
        try testing.expectEqual(0, self.pool.reserved);
        try testing.expectEqual(self.pool.next, self.pool.turn);
    }
};

test "empty, serial and limited-thread batches preserve every index exactly once" {
    var pool = Pool.init(default_workers, sample);
    for ([_]usize{ 0, 1, 2 }) |limit| {
        var threaded = Io.Threaded.init(testing.allocator, .{ .concurrent_limit = .limited(limit) });
        defer threaded.deinit();
        var batch = BatchTest{ .pool = &pool, .io = threaded.io() };
        pool.run(batch.io, 0, &batch, BatchTest.work);
        try batch.verify(0);
        batch.run();
        try batch.verify(1);
    }
}

test "concurrent batches and single loads share one admission queue" {
    var pool = Pool.init(4, sample);
    const io = testing.io;
    var batch = BatchTest{ .pool = &pool, .io = io };
    var group: Io.Group = .init;
    defer group.cancel(io);
    for (0..3) |_| group.concurrent(io, BatchTest.run, .{&batch}) catch batch.run();
    for (0..32) |i| {
        var single = try pool.acquire(io, 128 * mib, if (i % 3 == 0) null else mib);
        single.release();
    }
    try group.await(io);
    try batch.verify(3);
}

test "canceling a batch joins active and queued workers and releases their slots" {
    const Request = struct {
        started: Io.Event = .unset,
        blocked: Io.Event = .unset,
        canceled: bool = false,
        pool: Pool = Pool.init(2, sample),
        done: [2]bool = @splat(false),

        fn work(self: *@This(), index: usize) void {
            const io = testing.io;
            var ticket = self.pool.acquire(io, null, null) catch unreachable;
            defer ticket.release();
            if (!self.started.isSet()) {
                self.started.set(io);
                self.blocked.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }) catch |err| {
                    self.canceled = err == error.Canceled;
                };
            }
            self.done[index] = true;
        }

        fn run(self: *@This()) void {
            self.pool.run(testing.io, self.done.len, self, work);
        }
    };
    var request = Request{};
    var future = testing.io.concurrent(Request.run, .{&request}) catch return error.SkipZigTest;
    request.started.waitUncancelable(testing.io);
    future.cancel(testing.io);
    try testing.expect(request.canceled);
    try testing.expectEqualSlices(bool, &.{ true, true }, &request.done);
    try testing.expectEqual(0, request.pool.active);
    try testing.expectEqual(0, request.pool.workers);
}
