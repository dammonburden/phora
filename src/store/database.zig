// Phora — In-Memory Analysis Database
// Holds all analysis results indexed by address for O(1) lookup.
// This is the central data store that all MCP tools query.

const std = @import("std");
const types = @import("../types.zig");
const xref_mod = @import("../analysis/xref.zig");

// ============================================================================
// Candidate-based procedure resolution
// ============================================================================

pub const Confidence = enum(u8) { exact = 4, high = 3, medium = 2, low = 1, unknown = 0 };
pub const CandidateSource = enum(u4) { sized_range, nearest_entry, section_clamped, call_target, prologue };

pub const ProcCandidate = struct {
    proc: types.Procedure,
    confidence: Confidence,
    source: CandidateSource,
};

/// Match a value against a pattern that may contain pipe-separated alternatives (OR match).
/// E.g., "cheat|exploit|hack" matches if any of the sub-patterns match.
fn substringMatchMulti(haystack: []const u8, pattern: []const u8) bool {
    // Check if pattern contains '|' for multi-pattern OR matching
    if (std.mem.find(u8, pattern, "|") == null) {
        return std.mem.find(u8, haystack, pattern) != null;
    }

    // Split on '|' and check each sub-pattern
    var rest: []const u8 = pattern;
    while (rest.len > 0) {
        const sep_pos = std.mem.find(u8, rest, "|");
        const sub = if (sep_pos) |pos| rest[0..pos] else rest;
        if (sub.len > 0 and std.mem.find(u8, haystack, sub) != null) {
            return true;
        }
        if (sep_pos) |pos| {
            rest = rest[pos + 1 ..];
        } else {
            break;
        }
    }
    return false;
}

/// Central analysis database. Indexes all results by address.
pub const Database = struct {
    allocator: std.mem.Allocator,
    io: std.Io,

    /// Read-write lock for concurrent access from MCP tool handlers.
    /// Readers (search, get_*, analyze_*, etc.) take shared locks.
    /// Writers (annotate, rebase, mark_data_type) take exclusive locks.
    rw_lock: std.Io.RwLock,

    /// Procedures indexed by entry address.
    procedures: std.AutoHashMap(u64, types.Procedure),

    /// Strings indexed by address.
    strings: std.AutoHashMap(u64, types.String),

    /// Cross-references.
    xrefs: xref_mod.XrefTracker,

    /// Imports indexed by address.
    imports: std.AutoHashMap(u64, types.Import),

    /// Annotations indexed by address (multiple per address).
    annotations: std.AutoHashMap(u64, std.array_list.Managed(types.Annotation)),

    /// Instructions indexed by address.
    instructions: std.AutoHashMap(u64, types.Instruction),

    /// Symbol names indexed by address.
    symbols: std.AutoHashMap(u64, []const u8),

    /// IR results indexed by procedure entry address.
    ir_cache: std.AutoHashMap(u64, types.IRFunction),

    /// v7.16 W4: dedicated arena for cached-IR CONTENT (statements, duped
    /// operand strings, variables). Cached IR outlives the request that lifted
    /// it, so it must NOT be allocated from a per-request arena (that was the
    /// cross-request use-after-free). Lifting into this store-lifetime arena
    /// keeps cached IR valid for the doc's life and frees it all in one shot on
    /// `deinit` — no per-string ownership tracking, no double-free risk.
    ir_arena: std.heap.ArenaAllocator,

    /// v7.16 W4: guards ALL access to `ir_cache` + `ir_arena`. Lifting happens
    /// under only the SHARED rw_lock, so concurrent lifts on one doc would race
    /// on the non-thread-safe ArenaAllocator + AutoHashMap. This mutex serializes
    /// the check+lift+put in `ensureLiftedIR` and the map read in `getCachedIR`
    /// (mirrors the call_index_mutex pattern). Always taken AFTER rw_lock; the
    /// lift path never re-acquires rw_lock, so no lock-order inversion.
    ir_mutex: std.Io.Mutex,

    /// CFG results indexed by procedure entry address.
    cfg_cache: std.AutoHashMap(u64, types.CfgResult),
    /// Cached graphs own their slices independently of tool-request arenas.
    /// Immutable once inserted; readers may use them after releasing this lock.
    cfg_arena: std.heap.ArenaAllocator,
    cfg_mutex: std.Io.Mutex,

    /// Pre-lowercased string cache for fast case-insensitive search.
    /// Built lazily on first case-insensitive query, invalidated on addString.
    strings_lower: ?std.AutoHashMap(u64, []const u8) = null,

    /// Monotonic snapshot counter — incremented on every mutation.
    /// Agents use this for snapshot isolation (detect stale reads).
    snapshot_id: u64 = 0,
    /// Sorted view of `procedures` for O(log n) address lookups. Backward call graph
    /// traversal uses this index to avoid scanning every procedure for each caller edge.
    /// Built on demand and refreshed when the snapshot ID or procedure count changes.
    proc_index: ProcIndex = .{},
    proc_index_mutex: std.Io.Mutex = .init,

    pub fn init(allocator: std.mem.Allocator, io: std.Io) Database {
        return .{
            .allocator = allocator,
            .io = io,
            .rw_lock = .init,
            .procedures = std.AutoHashMap(u64, types.Procedure).init(allocator),
            .strings = std.AutoHashMap(u64, types.String).init(allocator),
            .xrefs = xref_mod.XrefTracker.init(allocator, io),
            .imports = std.AutoHashMap(u64, types.Import).init(allocator),
            .annotations = std.AutoHashMap(u64, std.array_list.Managed(types.Annotation)).init(allocator),
            .instructions = std.AutoHashMap(u64, types.Instruction).init(allocator),
            .symbols = std.AutoHashMap(u64, []const u8).init(allocator),
            .ir_cache = std.AutoHashMap(u64, types.IRFunction).init(allocator),
            .ir_arena = std.heap.ArenaAllocator.init(allocator),
            .ir_mutex = .init,
            .cfg_cache = std.AutoHashMap(u64, types.CfgResult).init(allocator),
            .cfg_arena = std.heap.ArenaAllocator.init(allocator),
            .cfg_mutex = .init,
        };
    }

    /// Store-lifetime allocator for cached-IR content (see `ir_arena`).
    pub fn irAllocator(self: *Database) std.mem.Allocator {
        return self.ir_arena.allocator();
    }

    pub fn deinit(self: *Database) void {
        if (self.strings_lower) |*cache| {
            var it = cache.iterator();
            while (it.next()) |entry| {
                self.allocator.free(entry.value_ptr.*);
            }
            cache.deinit();
        }

        self.procedures.deinit();
        self.strings.deinit();
        self.xrefs.deinit();
        self.imports.deinit();

        var ann_it = self.annotations.valueIterator();
        while (ann_it.next()) |list| {
            list.deinit();
        }
        self.annotations.deinit();

        self.instructions.deinit();
        self.symbols.deinit();
        self.ir_cache.deinit();
        self.ir_arena.deinit(); // frees all cached-IR content in one shot
        self.cfg_cache.deinit();
        self.cfg_arena.deinit();
        self.proc_index.free(self.allocator);
    }

    // ========================================================================
    // Procedures
    // ========================================================================

    pub fn addProcedure(self: *Database, proc: types.Procedure) !void {
        try self.procedures.put(proc.entry, proc);
        self.snapshot_id += 1;
    }

    pub fn getProcedure(self: *const Database, address: u64) ?types.Procedure {
        return self.procedures.get(address);
    }

    /// Return up to `max` candidate procedures that may contain `address`,
    /// ranked by confidence. Callers get visibility into ambiguity.
    const CandidateResult = struct { items: [3]ProcCandidate, count: u8 };

    const ProcIndex = struct {
        snapshot: u64 = std.math.maxInt(u64),
        count: usize = 0,
        /// Entries of all procedures, ascending, with their sizes.
        entries: []u64 = &.{},
        sizes: []u64 = &.{},
        /// max_end[i] = max(entry + size) over sized procedures in entries[0..i+1]; lets a
        /// backward scan stop as soon as no earlier procedure can still contain the address.
        max_end: []u64 = &.{},
        /// Entries of procedures with unknown size (size == 0), ascending.
        unsized: []u64 = &.{},

        fn free(self: *ProcIndex, a: std.mem.Allocator) void {
            a.free(self.entries);
            a.free(self.sizes);
            a.free(self.max_end);
            a.free(self.unsized);
            self.* = .{};
        }
    };

    /// Rebuild `proc_index` if the procedure set changed. Caller holds proc_index_mutex.
    fn refreshProcIndex(self: *Database) !void {
        const n = self.procedures.count();
        if (self.proc_index.snapshot == self.snapshot_id and self.proc_index.count == n) return;
        self.proc_index.free(self.allocator);
        const Pair = struct { entry: u64, size: u64 };
        const pairs = try self.allocator.alloc(Pair, n);
        defer self.allocator.free(pairs);
        var it = self.procedures.valueIterator();
        var k: usize = 0;
        var unsized_n: usize = 0;
        while (it.next()) |proc| : (k += 1) {
            pairs[k] = .{ .entry = proc.entry, .size = proc.size };
            if (proc.size == 0) unsized_n += 1;
        }
        std.mem.sort(Pair, pairs, {}, struct {
            fn lt(_: void, x: Pair, y: Pair) bool {
                return x.entry < y.entry;
            }
        }.lt);
        var idx: ProcIndex = .{ .snapshot = self.snapshot_id, .count = n };
        errdefer idx.free(self.allocator);
        idx.entries = try self.allocator.alloc(u64, n);
        idx.sizes = try self.allocator.alloc(u64, n);
        idx.max_end = try self.allocator.alloc(u64, n);
        idx.unsized = try self.allocator.alloc(u64, unsized_n);
        var running: u64 = 0;
        var u: usize = 0;
        for (pairs, 0..) |pr, i| {
            idx.entries[i] = pr.entry;
            idx.sizes[i] = pr.size;
            if (pr.size > 0) running = @max(running, pr.entry +| pr.size);
            idx.max_end[i] = running;
            if (pr.size == 0) {
                idx.unsized[u] = pr.entry;
                u += 1;
            }
        }
        self.proc_index = idx;
    }

    /// Number of elements of `sorted` that are <= value.
    fn countAtMost(sorted: []const u64, value: u64) usize {
        var lo: usize = 0;
        var hi: usize = sorted.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (sorted[mid] <= value) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    pub fn getProcedureCandidates(self: *const Database, address: u64, max: u8) CandidateResult {
        var result: CandidateResult = .{ .items = undefined, .count = 0 };
        const cap = @min(max, 3);

        // Pass 1: sized procedures whose [entry, entry+size) contains address → exact when the
        // address is the entry, else high. Pass 2 (only if pass 1 found nothing): the nearest
        // unsized (size=0) procedure entry at or below address → medium. Both use the sorted
        // index; the result matches the old full scans except that overlapping pass-1 matches
        // are now ranked like pass 3 (closest entry first) instead of in hash-map order.
        @constCast(self).proc_index_mutex.lockUncancelable(self.io);
        defer @constCast(self).proc_index_mutex.unlock(self.io);
        @constCast(self).refreshProcIndex() catch return self.getProcedureCandidatesScan(address, max);
        const idx = &self.proc_index;
        var pos = countAtMost(idx.entries, address);
        while (pos > 0 and result.count < cap) {
            pos -= 1;
            if (idx.max_end[pos] <= address) break;
            const size = idx.sizes[pos];
            if (size > 0 and address < idx.entries[pos] +| size) {
                const proc = self.procedures.get(idx.entries[pos]) orelse continue;
                result.items[result.count] = .{
                    .proc = proc,
                    .confidence = if (address == proc.entry) .exact else .high,
                    .source = .sized_range,
                };
                result.count += 1;
            }
        }

        if (result.count == 0) {
            const q = countAtMost(idx.unsized, address);
            if (q > 0) {
                if (self.procedures.get(idx.unsized[q - 1])) |b| {
                    result.items[0] = .{ .proc = b, .confidence = .medium, .source = .nearest_entry };
                    result.count = 1;
                }
            }
        }

        // Pass 3: rank by proximity — if we have multiple candidates, sort
        // so the closest entry is first (already the case from pass 2 since
        // we only add one nearest-entry candidate, but future passes for
        // section_clamped / call_target may add more).
        if (result.count > 1) {
            // Simple insertion sort by confidence descending, then proximity.
            var i: u8 = 1;
            while (i < result.count) : (i += 1) {
                var j: u8 = i;
                while (j > 0) {
                    const a_conf = @backingInt(result.items[j].confidence);
                    const b_conf = @backingInt(result.items[j - 1].confidence);
                    if (a_conf > b_conf or
                        (a_conf == b_conf and
                            absDiff(result.items[j].proc.entry, address) <
                                absDiff(result.items[j - 1].proc.entry, address)))
                    {
                        const tmp = result.items[j];
                        result.items[j] = result.items[j - 1];
                        result.items[j - 1] = tmp;
                    }
                    j -= 1;
                }
            }
        }

        return result;
    }

    /// The original full-scan lookup: fallback when the index cannot be allocated, and the
    /// oracle the index is tested against.
    pub fn getProcedureCandidatesScan(self: *const Database, address: u64, max: u8) CandidateResult {
        var result: CandidateResult = .{ .items = undefined, .count = 0 };
        const cap = @min(max, 3);

        // Pass 1: exact sized range match → exact confidence (size known and
        // addr falls within [entry, entry+size)). If the entry matches exactly
        // and size is known, promote to exact; otherwise high.
        var it = self.procedures.valueIterator();
        while (it.next()) |proc| {
            if (proc.size > 0 and address >= proc.entry and address < proc.entry +| proc.size) {
                if (result.count < cap) {
                    const conf: Confidence = if (address == proc.entry) .exact else .high;
                    result.items[result.count] = .{
                        .proc = proc.*,
                        .confidence = conf,
                        .source = .sized_range,
                    };
                    result.count += 1;
                }
            }
        }

        // If we already found an exact/high match, return early.
        if (result.count > 0) return result;

        // Pass 2: nearest entry below → medium confidence.
        // Only consider procedures with unknown size (size=0). Procedures
        // with known sizes that didn't match in pass 1 are definitively
        // ruled out — the address is not inside them.
        var best: ?types.Procedure = null;
        var best_entry: u64 = 0;
        var it2 = self.procedures.valueIterator();
        while (it2.next()) |proc| {
            if (proc.size == 0 and proc.entry <= address and proc.entry >= best_entry) {
                best = proc.*;
                best_entry = proc.entry;
            }
        }

        if (best) |b| {
            if (result.count < cap) {
                result.items[result.count] = .{
                    .proc = b,
                    .confidence = .medium,
                    .source = .nearest_entry,
                };
                result.count += 1;
            }
        }

        // Pass 3: rank by proximity — if we have multiple candidates, sort
        // so the closest entry is first (already the case from pass 2 since
        // we only add one nearest-entry candidate, but future passes for
        // section_clamped / call_target may add more).
        if (result.count > 1) {
            // Simple insertion sort by confidence descending, then proximity.
            var i: u8 = 1;
            while (i < result.count) : (i += 1) {
                var j: u8 = i;
                while (j > 0) {
                    const a_conf = @backingInt(result.items[j].confidence);
                    const b_conf = @backingInt(result.items[j - 1].confidence);
                    if (a_conf > b_conf or
                        (a_conf == b_conf and
                            absDiff(result.items[j].proc.entry, address) <
                                absDiff(result.items[j - 1].proc.entry, address)))
                    {
                        const tmp = result.items[j];
                        result.items[j] = result.items[j - 1];
                        result.items[j - 1] = tmp;
                    }
                    j -= 1;
                }
            }
        }

        return result;
    }

    /// Find the procedure that contains a given address (backward-compat wrapper).
    /// Returns the top candidate from `getProcedureCandidates`.
    pub fn getProcedureContaining(self: *const Database, address: u64) ?types.Procedure {
        const candidates = self.getProcedureCandidates(address, 1);
        return if (candidates.count > 0) candidates.items[0].proc else null;
    }

    /// Return the current snapshot ID (monotonic mutation counter).
    pub fn getSnapshotId(self: *const Database) u64 {
        return self.snapshot_id;
    }

    pub fn getAllProcedures(self: *const Database, allocator: std.mem.Allocator) ![]types.Procedure {
        var result = std.array_list.Managed(types.Procedure).init(allocator);
        errdefer result.deinit();

        var it = self.procedures.valueIterator();
        while (it.next()) |proc| {
            try result.append(proc.*);
        }

        // Sort by entry address
        std.mem.sort(types.Procedure, result.items, {}, struct {
            fn lessThan(_: void, a: types.Procedure, b: types.Procedure) bool {
                return a.entry < b.entry;
            }
        }.lessThan);

        return result.toOwnedSlice();
    }

    // ========================================================================
    // Strings
    // ========================================================================

    pub fn addString(self: *Database, str: types.String) !void {
        try self.strings.put(str.address, str);
        // Invalidate lowercase cache so it gets rebuilt on next search.
        if (self.strings_lower) |*cache| {
            var it = cache.iterator();
            while (it.next()) |entry| {
                self.allocator.free(entry.value_ptr.*);
            }
            cache.deinit();
            self.strings_lower = null;
        }
    }

    pub fn getString(self: *const Database, address: u64) ?types.String {
        return self.strings.get(address);
    }

    pub fn getAllStrings(self: *const Database, allocator: std.mem.Allocator) ![]types.String {
        var result = std.array_list.Managed(types.String).init(allocator);
        errdefer result.deinit();

        var it = self.strings.valueIterator();
        while (it.next()) |str| {
            try result.append(str.*);
        }

        std.mem.sort(types.String, result.items, {}, struct {
            fn lessThan(_: void, a: types.String, b: types.String) bool {
                return a.address < b.address;
            }
        }.lessThan);

        return result.toOwnedSlice();
    }

    /// Build the pre-lowercased string cache lazily on first use.
    fn ensureLowercaseCache(self: *Database) void {
        if (self.strings_lower != null) return;
        var cache = std.AutoHashMap(u64, []const u8).init(self.allocator);
        var it = self.strings.iterator();
        while (it.next()) |entry| {
            const s = entry.value_ptr.value;
            const lower = self.allocator.alloc(u8, s.len) catch continue;
            for (s, 0..) |c, i| {
                lower[i] = if (c >= 'A' and c <= 'Z') c + 32 else c;
            }
            cache.put(entry.key_ptr.*, lower) catch {};
        }
        self.strings_lower = cache;
    }

    /// Search strings by pattern (substring match, supports pipe-separated OR).
    pub fn searchStrings(
        self: *Database,
        allocator: std.mem.Allocator,
        pattern: []const u8,
        max_results: u32,
    ) ![]types.String {
        var result = std.array_list.Managed(types.String).init(allocator);
        errdefer result.deinit();

        var it = self.strings.valueIterator();
        while (it.next()) |str| {
            if (result.items.len >= max_results) break;
            if (str.value.len < pattern.len) continue;
            if (str.value.len < 4 and pattern.len >= 4) continue;
            if (substringMatchMulti(str.value, pattern)) {
                try result.append(str.*);
            }
        }

        return result.toOwnedSlice();
    }

    // ========================================================================
    // Imports
    // ========================================================================

    pub fn addImport(self: *Database, imp: types.Import) !void {
        try self.imports.put(imp.address, imp);
        self.snapshot_id += 1;
    }

    pub fn getImport(self: *const Database, address: u64) ?types.Import {
        return self.imports.get(address);
    }

    pub fn getAllImports(self: *const Database, allocator: std.mem.Allocator) ![]types.Import {
        var result = std.array_list.Managed(types.Import).init(allocator);
        errdefer result.deinit();

        var it = self.imports.valueIterator();
        while (it.next()) |imp| {
            try result.append(imp.*);
        }

        std.mem.sort(types.Import, result.items, {}, struct {
            fn lessThan(_: void, a: types.Import, b: types.Import) bool {
                return a.address < b.address;
            }
        }.lessThan);

        return result.toOwnedSlice();
    }

    // ========================================================================
    // Annotations
    // ========================================================================

    pub fn addAnnotation(self: *Database, ann: types.Annotation) !void {
        const entry = try self.annotations.getOrPut(ann.address);
        if (!entry.found_existing) {
            entry.value_ptr.* = std.array_list.Managed(types.Annotation).init(self.allocator);
        }
        try entry.value_ptr.append(ann);
        self.snapshot_id += 1;
    }

    /// The caller holds the write lock and owns retained values and session IDs.
    /// Reserve every append before the first removal so an allocation failure
    /// cannot commit part of a mixed batch.
    pub fn applyAnnotations(
        self: *Database,
        scratch: std.mem.Allocator,
        ops: []const types.AnnotateOp,
        session_id: []const u8,
        timestamp: i64,
    ) !void {
        var additions = std.AutoHashMap(u64, usize).init(scratch);
        defer additions.deinit();
        for (ops) |op| {
            if (op.op_type == .remove_tag) continue;
            const count = try additions.getOrPut(op.address);
            if (!count.found_existing) count.value_ptr.* = 0;
            count.value_ptr.* += 1;
        }

        // Empty lists may be needed by a later add at the same address.
        // Reclaim them on exit, including any created during a failed reserve.
        defer for (ops) |op| {
            const list = self.annotations.getPtr(op.address) orelse continue;
            if (list.items.len != 0) continue;
            list.deinit();
            _ = self.annotations.remove(op.address);
        };
        var it = additions.iterator();
        while (it.next()) |count| {
            const slot = try self.annotations.getOrPut(count.key_ptr.*);
            if (!slot.found_existing) slot.value_ptr.* = std.array_list.Managed(types.Annotation).init(self.allocator);
            try slot.value_ptr.ensureUnusedCapacity(count.value_ptr.*);
        }

        for (ops) |op| {
            if (op.op_type == .remove_tag) {
                const list = self.annotations.getPtr(op.address) orelse continue;
                // Older projects can contain duplicate tags. Keep the original
                // order of every other annotation, including same-text comments.
                var kept: usize = 0;
                for (list.items, 0..) |ann, i| {
                    if (ann.kind == .tag and std.mem.eql(u8, ann.value, op.value)) continue;
                    if (kept != i) list.items[kept] = ann;
                    kept += 1;
                }
                if (kept == list.items.len) continue;
                list.shrinkRetainingCapacity(kept);
            } else {
                self.annotations.getPtr(op.address).?.appendAssumeCapacity(.{
                    .address = op.address,
                    .kind = switch (op.op_type) {
                        .set_name => .name,
                        .set_comment => .comment,
                        .add_tag => .tag,
                        .set_type => .type_override,
                        .remove_tag => unreachable,
                    },
                    .value = op.value,
                    .session_id = session_id,
                    .timestamp = timestamp,
                });
            }
            self.snapshot_id += 1;
        }
    }

    pub fn getAnnotations(self: *const Database, address: u64) []const types.Annotation {
        if (self.annotations.get(address)) |list| {
            return list.items;
        }
        return &.{};
    }

    // ========================================================================
    // Instructions
    // ========================================================================

    pub fn addInstruction(self: *Database, inst: types.Instruction) !void {
        // Store the instruction. The operands are in the owned buffer
        // (operands_buf), but the operands slice points to the source struct's
        // buffer. After put(), fix up the slice to point to the stored copy's buffer.
        try self.instructions.put(inst.address, inst);
        if (self.instructions.getPtr(inst.address)) |stored| {
            stored.operands = stored.operands_buf[0..stored.operands_len];
        }
        self.snapshot_id += 1;
    }

    pub fn getInstruction(self: *const Database, address: u64) ?types.Instruction {
        const ptr = self.instructions.getPtr(address) orelse return null;
        var inst = ptr.*;
        // v7.15.2 C1: Instruction.operands is a self-referential slice into
        // operands_buf. addInstruction fixes it up to point at the stored
        // entry's buffer, but subsequent HashMap growth/rehash moves entries —
        // leaving .operands pointing at a freed bucket. Re-derive from the
        // CURRENT HashMap entry's own operands_buf via getPtr; the slice is
        // valid until the next addInstruction triggers another rehash. The
        // local-copy variant of this fix doesn't work — the slice would point
        // at the stack frame that dies on return. SIGSEGVs decompile when the
        // lift loop reads garbage operands (recursive panic in std.debug.print
        // on bad UTF-8).
        inst.operands = ptr.operands_buf[0..ptr.operands_len];
        return inst;
    }

    /// Get instruction operands as a properly-owned slice.
    /// The Instruction.operands slice is a self-referential pointer that becomes
    /// dangling after copies. Use this instead to get valid operand text.
    pub fn getInstructionOperands(self: *const Database, address: u64) []const u8 {
        if (self.instructions.getPtr(address)) |ptr| {
            return ptr.operands_buf[0..ptr.operands_len];
        }
        return &.{};
    }

    // ========================================================================
    // Symbols
    // ========================================================================

    pub fn addSymbol(self: *Database, address: u64, name: []const u8) !void {
        try self.symbols.put(address, name);
    }

    pub fn removeSymbol(self: *Database, address: u64) void {
        _ = self.symbols.remove(address);
    }

    pub fn getSymbolName(self: *const Database, address: u64) ?[]const u8 {
        return self.symbols.get(address);
    }

    /// Resolve an address to a name. Checks symbols first, then procedures, then imports.
    pub fn resolveName(self: *const Database, address: u64) ?[]const u8 {
        if (self.symbols.get(address)) |name| return name;
        if (self.procedures.get(address)) |proc| return proc.name;
        if (self.imports.get(address)) |imp| return imp.name;
        return null;
    }

    // ========================================================================
    // IR Cache
    // ========================================================================

    // v7.16 W4: the old unlocked `cacheIR` helper was removed — it would have
    // bypassed `ir_mutex`. The sole writer (`ensureLiftedIR`) puts into
    // `ir_cache` directly while holding the mutex.

    /// v7.16 W4: takes `ir_mutex` so a concurrent lift (map put + arena alloc)
    /// under the shared rw_lock can't corrupt the map mid-read. The returned
    /// IRFunction is a value copy; its slices point into the append-only
    /// `ir_arena` (never freed until deinit), so they stay valid after unlock.
    /// NOTE: callers already holding `ir_mutex` (ensureLiftedIR) must use the
    /// raw `ir_cache` map directly to avoid re-entrant lock.
    pub fn getCachedIR(self: *Database, address: u64) ?types.IRFunction {
        self.ir_mutex.lockUncancelable(self.io);
        defer self.ir_mutex.unlock(self.io);
        return self.ir_cache.get(address);
    }

    // ========================================================================
    // CFG Cache
    // ========================================================================

    pub fn cacheCfg(self: *Database, address: u64, cfg_result: types.CfgResult) !void {
        self.cfg_mutex.lockUncancelable(self.io);
        defer self.cfg_mutex.unlock(self.io);
        if (self.cfg_cache.contains(address)) return;
        const a = self.cfg_arena.allocator();
        const blocks = try a.dupe(types.BasicBlock, cfg_result.basic_blocks);
        for (blocks) |*block| {
            block.successors = try a.dupe(u64, block.successors);
            block.predecessors = try a.dupe(u64, block.predecessors);
        }
        try self.cfg_cache.put(address, .{
            .basic_blocks = blocks,
            .edges = try a.dupe(types.CfgEdge, cfg_result.edges),
        });
    }

    pub fn getCachedCfg(self: *Database, address: u64) ?types.CfgResult {
        self.cfg_mutex.lockUncancelable(self.io);
        defer self.cfg_mutex.unlock(self.io);
        return self.cfg_cache.get(address);
    }

    // ========================================================================
    // Statistics
    // ========================================================================

    pub fn getStats(self: *const Database) types.DocumentStats {
        return .{
            .procedure_count = @intCast(self.procedures.count()),
            .string_count = @intCast(self.strings.count()),
            .import_count = @intCast(self.imports.count()),
            .segment_count = 0, // segments live on Document, not DB
            .section_count = 0,
            .total_size = 0,
        };
    }

    // ========================================================================
    // Search
    // ========================================================================

    /// Unified search across all indexed data.
    pub fn search(
        self: *Database,
        allocator: std.mem.Allocator,
        query: types.SearchQuery,
    ) ![]types.SearchResult {
        var results = std.array_list.Managed(types.SearchResult).init(allocator);
        errdefer results.deinit();

        switch (query.query_type) {
            .name => {
                if (query.pattern) |pattern| {
                    // Search procedure names
                    var proc_it = self.procedures.iterator();
                    while (proc_it.next()) |entry| {
                        if (results.items.len >= query.max_results) break;
                        if (entry.value_ptr.name) |name| {
                            if (substringMatchMultiCI(name, pattern, query.case_insensitive)) {
                                const xref_count: u32 = @intCast(self.xrefs.getRefsTo(entry.key_ptr.*).len);
                                if (query.max_xrefs) |max| {
                                    if (xref_count > max) continue;
                                }
                                try results.append(.{
                                    .address = entry.key_ptr.*,
                                    .match_text = name,
                                    .result_type = "procedure",
                                    .xref_count = xref_count,
                                });
                            }
                        }
                    }
                    // Search symbol names
                    var sym_it = self.symbols.iterator();
                    while (sym_it.next()) |entry| {
                        if (results.items.len >= query.max_results) break;
                        if (substringMatchMultiCI(entry.value_ptr.*, pattern, query.case_insensitive)) {
                            const xref_count: u32 = @intCast(self.xrefs.getRefsTo(entry.key_ptr.*).len);
                            if (query.max_xrefs) |max| {
                                if (xref_count > max) continue;
                            }
                            try results.append(.{
                                .address = entry.key_ptr.*,
                                .match_text = entry.value_ptr.*,
                                .result_type = "symbol",
                                .xref_count = xref_count,
                            });
                        }
                    }
                }
            },
            .string => {
                if (query.pattern) |pattern| {
                    if (query.case_insensitive) {
                        // Use pre-lowered cache for O(1) lowercase lookups
                        self.ensureLowercaseCache();
                        var str_it = self.strings.iterator();
                        while (str_it.next()) |entry| {
                            if (results.items.len >= query.max_results) break;
                            const str = entry.value_ptr;
                            if (str.value.len < pattern.len) continue;
                            if (str.value.len < 4 and pattern.len >= 4) continue;
                            if (self.strings_lower.?.get(entry.key_ptr.*)) |lower_val| {
                                if (substringMatchMulti(lower_val, pattern)) {
                                    try results.append(.{
                                        .address = str.address,
                                        .match_text = str.value,
                                        .result_type = "string",
                                    });
                                }
                            }
                        }
                    } else {
                        var str_it = self.strings.valueIterator();
                        while (str_it.next()) |str| {
                            if (results.items.len >= query.max_results) break;
                            if (str.value.len < pattern.len) continue;
                            if (str.value.len < 4 and pattern.len >= 4) continue;
                            if (substringMatchMulti(str.value, pattern)) {
                                try results.append(.{
                                    .address = str.address,
                                    .match_text = str.value,
                                    .result_type = "string",
                                });
                            }
                        }
                    }
                }
            },
            .callers_of => {
                if (query.address) |addr| {
                    const refs = self.xrefs.getRefsTo(addr);
                    for (refs) |xref| {
                        if (results.items.len >= query.max_results) break;
                        if (xref.xref_type == .call) {
                            try results.append(.{
                                .address = xref.from,
                                .match_text = self.resolveName(xref.from) orelse "unknown",
                                .result_type = "caller",
                            });
                        }
                    }
                }
            },
            .callees_of => {
                if (query.address) |addr| {
                    const refs = self.xrefs.getRefsFrom(addr);
                    for (refs) |xref| {
                        if (results.items.len >= query.max_results) break;
                        if (xref.xref_type == .call) {
                            try results.append(.{
                                .address = xref.to,
                                .match_text = self.resolveName(xref.to) orelse "unknown",
                                .result_type = "callee",
                            });
                        }
                    }
                }
            },
            .procedures => {
                var proc_it = self.procedures.valueIterator();
                while (proc_it.next()) |proc| {
                    if (results.items.len >= query.max_results) break;
                    // Check symbols first (for annotated names), fall back to proc.name
                    const name = self.symbols.get(proc.entry) orelse proc.name orelse "unnamed";
                    if (query.pattern) |p| {
                        if (!substringMatchMultiCI(name, p, query.case_insensitive)) continue;
                    }
                    const xref_count: u32 = @intCast(self.xrefs.getRefsTo(proc.entry).len);
                    if (query.max_xrefs) |max| {
                        if (xref_count > max) continue;
                    }
                    try results.append(.{
                        .address = proc.entry,
                        .match_text = name,
                        .result_type = "procedure",
                        .xref_count = xref_count,
                    });
                }
            },
            .imports => {
                var imp_it = self.imports.valueIterator();
                while (imp_it.next()) |imp| {
                    if (results.items.len >= query.max_results) break;
                    if (query.pattern) |p| {
                        if (!substringMatchMultiCI(imp.name, p, query.case_insensitive)) continue;
                    }
                    try results.append(.{
                        .address = imp.address,
                        .match_text = imp.name,
                        .result_type = "import",
                    });
                }
            },
            .string_refs => {
                if (query.pattern) |pattern| {
                    if (query.max_results == 0 or self.xrefs.count() == 0) return results.toOwnedSlice();
                    if (query.case_insensitive) self.ensureLowercaseCache();
                    const resolve_pages = self.instructions.count() != 0;
                    var matches = std.AutoHashMap(u64, []const u8).init(allocator);
                    defer matches.deinit();
                    var targets: std.ArrayList(u64) = .empty;
                    defer targets.deinit(allocator);

                    // Search the smaller set of matching targets directly in
                    // the reverse index. Only a database containing decoded
                    // instructions can resolve a page reference via ADRP+ADD.
                    var string_it = self.strings.valueIterator();
                    while (string_it.next()) |str| {
                        if (str.value.len < pattern.len) continue;
                        const value = if (query.case_insensitive)
                            self.strings_lower.?.get(str.address) orelse continue
                        else
                            str.value;
                        if (!substringMatchMulti(value, pattern)) continue;
                        try targets.append(allocator, str.address);
                        if (resolve_pages) {
                            try matches.put(str.address, str.value);
                            const page = str.address & ~@as(u64, 0xFFF);
                            if (page != str.address) try targets.append(allocator, page);
                        }
                    }

                    std.mem.sortUnstable(u64, targets.items, {}, std.sort.asc(u64));
                    var seen_procs = std.AutoHashMap(u64, void).init(allocator);
                    defer seen_procs.deinit();
                    for (targets.items, 0..) |target, i| {
                        if (results.items.len >= query.max_results) break;
                        if (i > 0 and targets.items[i - 1] == target) continue;
                        const direct = if (resolve_pages) matches.get(target) else self.getString(target).?.value;
                        for (self.xrefs.getRefsTo(target)) |xref| {
                            if (results.items.len >= query.max_results) break;
                            const context = direct orelse blk: {
                                if (xref.xref_type != .data_read) continue;
                                const next = std.math.add(u64, xref.from, 4) catch continue;
                                const inst = self.getInstruction(next) orelse continue;
                                if (!std.mem.eql(u8, inst.mnemonic, "add") and !std.mem.eql(u8, inst.mnemonic, "ADD")) continue;
                                const imm = parseAddImmediate(self.getInstructionOperands(next)) orelse continue;
                                const address = std.math.add(u64, target, imm) catch continue;
                                break :blk matches.get(address) orelse continue;
                            };
                            const proc = self.getProcedureContaining(xref.from) orelse continue;
                            if (proc.size > 0 and proc.size <= 16) continue;
                            if ((try seen_procs.getOrPut(proc.entry)).found_existing) continue;
                            try results.append(.{
                                .address = proc.entry,
                                .match_text = proc.name orelse "unnamed",
                                .result_type = "procedure",
                                .context = context,
                            });
                        }
                    }
                }
            },
            .calls => {
                // Find all procedures that call a given function (by name pattern)
                if (query.pattern) |pattern| {
                    // First find addresses matching the pattern
                    var target_addrs = std.array_list.Managed(u64).init(allocator);
                    defer target_addrs.deinit();

                    var proc_it = self.procedures.iterator();
                    while (proc_it.next()) |entry| {
                        if (entry.value_ptr.name) |name| {
                            if (substringMatchMulti(name, pattern)) {
                                try target_addrs.append(entry.key_ptr.*);
                            }
                        }
                    }
                    var imp_it = self.imports.iterator();
                    while (imp_it.next()) |entry| {
                        if (substringMatchMulti(entry.value_ptr.name, pattern)) {
                            try target_addrs.append(entry.key_ptr.*);
                        }
                    }

                    // Now find all callers of those addresses
                    for (target_addrs.items) |target| {
                        const refs = self.xrefs.getRefsTo(target);
                        for (refs) |xref| {
                            if (results.items.len >= query.max_results) break;
                            if (xref.xref_type == .call) {
                                // Find which procedure contains this call site
                                if (self.getProcedureContaining(xref.from)) |caller_proc| {
                                    try results.append(.{
                                        .address = caller_proc.entry,
                                        .match_text = caller_proc.name orelse "unnamed",
                                        .result_type = "procedure",
                                    });
                                }
                            }
                        }
                    }
                }
            },
            .writers_of => {
                // v7.9.1 Q4: writers_of is handled by a dedicated path in
                // tools.zig (handleSearchWritersOf) that scans executable
                // segments for arch-specific lui+sw / adrp+str / mov-absolute
                // patterns targeting the given address. Return empty from the
                // generic db.search so the caller falls through to the
                // specialized handler.
            },
        }

        return results.toOwnedSlice();
    }
};

/// Parse the immediate value from an ADD instruction's operand string.
/// Expected format: "Xd, Xn, #0xOFF" or "Xd, Xn, #DEC"
fn parseAddImmediate(operands: []const u8) ?u64 {
    // Find '#' marker for immediate
    const hash_idx = std.mem.find(u8, operands, "#") orelse return null;
    const after_hash = operands[hash_idx + 1 ..];

    if (after_hash.len >= 2 and after_hash[0] == '0' and after_hash[1] == 'x') {
        // Hex: #0xABC
        var end: usize = 2;
        while (end < after_hash.len and isHexDigit(after_hash[end])) : (end += 1) {}
        return std.fmt.parseInt(u64, after_hash[2..end], 16) catch null;
    } else {
        // Decimal: #123
        var end: usize = 0;
        while (end < after_hash.len and after_hash[end] >= '0' and after_hash[end] <= '9') : (end += 1) {}
        if (end == 0) return null;
        return std.fmt.parseInt(u64, after_hash[0..end], 10) catch null;
    }
}

/// Absolute difference between two u64 values.
fn absDiff(a: u64, b: u64) u64 {
    return if (a >= b) a - b else b - a;
}

fn isHexDigit(c: u8) bool {
    return (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f') or (c >= 'A' and c <= 'F');
}

/// Case-insensitive version of substringMatchMulti.
/// If case_insensitive is false, behaves identically to substringMatchMulti.
fn substringMatchMultiCI(haystack: []const u8, pattern: []const u8, case_insensitive: bool) bool {
    if (!case_insensitive) return substringMatchMulti(haystack, pattern);

    // Lowercase haystack into a stack buffer
    var lower_buf: [4096]u8 = undefined;
    const hay_len = @min(haystack.len, lower_buf.len);
    for (haystack[0..hay_len], 0..) |c, i| {
        lower_buf[i] = if (c >= 'A' and c <= 'Z') c + 32 else c;
    }
    const lower_hay = lower_buf[0..hay_len];

    // Pattern should already be lowercased by the caller
    return substringMatchMulti(lower_hay, pattern);
}

// ============================================================================
// Tests
// ============================================================================

test "database add and get procedure" {
    const allocator = std.testing.allocator;
    var db = Database.init(allocator, std.testing.io);
    defer db.deinit();

    try db.addProcedure(.{
        .entry = 0x1000,
        .size = 64,
        .name = "_main",
    });

    const proc = db.getProcedure(0x1000);
    try std.testing.expect(proc != null);
    try std.testing.expectEqualStrings("_main", proc.?.name.?);
}

test "database resolve name" {
    const allocator = std.testing.allocator;
    var db = Database.init(allocator, std.testing.io);
    defer db.deinit();

    try db.addSymbol(0x1000, "_start");
    try db.addProcedure(.{ .entry = 0x2000, .size = 32, .name = "_main" });
    try db.addImport(.{ .address = 0x3000, .name = "printf" });

    try std.testing.expectEqualStrings("_start", db.resolveName(0x1000).?);
    try std.testing.expectEqualStrings("_main", db.resolveName(0x2000).?);
    try std.testing.expectEqualStrings("printf", db.resolveName(0x3000).?);
    try std.testing.expect(db.resolveName(0xDEAD) == null);
}

test "database procedure containing address" {
    const allocator = std.testing.allocator;
    var db = Database.init(allocator, std.testing.io);
    defer db.deinit();

    try db.addProcedure(.{ .entry = 0x1000, .size = 64 });
    try db.addProcedure(.{ .entry = 0x2000, .size = 32 });

    const p1 = db.getProcedureContaining(0x1020);
    try std.testing.expect(p1 != null);
    try std.testing.expectEqual(@as(u64, 0x1000), p1.?.entry);

    const p2 = db.getProcedureContaining(0x2010);
    try std.testing.expect(p2 != null);
    try std.testing.expectEqual(@as(u64, 0x2000), p2.?.entry);

    const p3 = db.getProcedureContaining(0x9000);
    try std.testing.expect(p3 == null);
}

test "database stats" {
    const allocator = std.testing.allocator;
    var db = Database.init(allocator, std.testing.io);
    defer db.deinit();

    try db.addProcedure(.{ .entry = 0x1000, .size = 64 });
    try db.addString(.{ .address = 0x2000, .value = "hello", .length = 5 });
    try db.addImport(.{ .address = 0x3000, .name = "printf" });

    const stats = db.getStats();
    try std.testing.expectEqual(@as(u32, 1), stats.procedure_count);
    try std.testing.expectEqual(@as(u32, 1), stats.string_count);
    try std.testing.expectEqual(@as(u32, 1), stats.import_count);
}

fn mixedAnnotationsTest(a: std.mem.Allocator) !void {
    var db = Database.init(a, std.testing.io);
    defer db.deinit();
    try db.addAnnotation(.{ .address = 1, .kind = .tag, .value = "old", .session_id = "restored", .timestamp = 1 });
    const snapshot = db.getSnapshotId();
    db.applyAnnotations(a, &.{
        .{ .op_type = .remove_tag, .address = 1, .value = "old" },
        .{ .op_type = .add_tag, .address = 2, .value = "new" },
        .{ .op_type = .add_tag, .address = 1, .value = "old" },
        .{ .op_type = .add_tag, .address = 3, .value = "transient" },
        .{ .op_type = .remove_tag, .address = 3, .value = "transient" },
    }, "current", 2) catch |err| {
        try std.testing.expectEqual(snapshot, db.getSnapshotId());
        try std.testing.expectEqual(@as(u32, 1), db.annotations.count());
        try std.testing.expectEqualStrings("restored", db.getAnnotations(1)[0].session_id);
        return err;
    };
    try std.testing.expectEqual(@as(usize, 1), db.getAnnotations(1).len);
    try std.testing.expectEqualStrings("current", db.getAnnotations(1)[0].session_id);
    try std.testing.expectEqualStrings("new", db.getAnnotations(2)[0].value);
    try std.testing.expect(!db.annotations.contains(3));
}

test "annotation tags: mixed edits preserve order and roll back on allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, mixedAnnotationsTest, .{});
}

fn cfgCacheOwnershipTest(a: std.mem.Allocator) !void {
    var db = Database.init(a, std.testing.io);
    defer db.deinit();
    var successors = [_]u64{0x1010};
    var predecessors = [_]u64{0x1000};
    var blocks = [_]types.BasicBlock{
        .{ .start = 0x1000, .size = 4, .instruction_count = 1, .successors = &successors, .predecessors = &.{}, .terminator = .jump },
        .{ .start = 0x1010, .size = 4, .instruction_count = 1, .successors = &.{}, .predecessors = &predecessors, .terminator = .@"return" },
    };
    var edges = [_]types.CfgEdge{.{ .from = 0x1000, .to = 0x1010, .edge_type = .unconditional }};
    try db.cacheCfg(0x1000, .{ .basic_blocks = &blocks, .edges = &edges });
    successors[0] = 0xdead;
    predecessors[0] = 0xbeef;
    blocks[0].start = 0x1004;
    edges[0].to = 0xdead;
    const cached = db.getCachedCfg(0x1000).?;
    try std.testing.expectEqual(@as(u64, 0x1000), cached.basic_blocks[0].start);
    try std.testing.expectEqual(@as(u64, 0x1010), cached.basic_blocks[0].successors[0]);
    try std.testing.expectEqual(@as(u64, 0x1000), cached.basic_blocks[1].predecessors[0]);
    try std.testing.expectEqual(@as(u64, 0x1010), cached.edges[0].to);
    try db.cacheCfg(0x1000, .{ .basic_blocks = &.{}, .edges = &.{} });
    try std.testing.expectEqual(@as(usize, 2), db.getCachedCfg(0x1000).?.basic_blocks.len);
}

test "CFG cache owns immutable graph slices independently of requests" {
    try cfgCacheOwnershipTest(std.testing.allocator);
}

test "CFG cache copy cleans up allocation failures" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, cfgCacheOwnershipTest, .{});
}

test "procedure index lookups match the full scan" {
    var db = Database.init(std.testing.allocator, std.testing.io);
    defer db.deinit();
    var rng = std.Random.DefaultPrng.init(0x20261113);
    const r = rng.random();
    var addr: u64 = 0x1000;
    var n: usize = 0;
    while (n < 400) : (n += 1) {
        addr += 4 + r.uintLessThan(u64, 64) * 4;
        // mostly sized, some unknown-size, a few overlapping (size reaches past later entries)
        const size: u64 = switch (r.uintLessThan(u8, 10)) {
            0, 1 => 0,
            2 => 400,
            else => 4 + r.uintLessThan(u64, 40) * 4,
        };
        try db.addProcedure(.{ .entry = addr, .size = size, .name = null });
    }
    var probe: u64 = 0;
    while (probe < addr + 512) : (probe += 3) {
        const fast = db.getProcedureCandidates(probe, 3);
        const slow = db.getProcedureCandidatesScan(probe, 3);
        try std.testing.expectEqual(slow.count, fast.count);
        if (fast.count == 0) continue;
        // Brute-force truth: every sized procedure containing probe.
        var truth = std.array_list.Managed(u64).init(std.testing.allocator);
        defer truth.deinit();
        var it = db.procedures.valueIterator();
        while (it.next()) |pp| {
            if (pp.size > 0 and probe >= pp.entry and probe < pp.entry +| pp.size) try truth.append(pp.entry);
        }
        std.mem.sort(u64, truth.items, {}, std.sort.desc(u64)); // nearest entry first
        if (truth.items.len == 0) {
            // Nearest unsized entry: one candidate, same as the scan.
            try std.testing.expectEqual(@as(u8, 1), fast.count);
            try std.testing.expectEqual(slow.items[0].proc.entry, fast.items[0].proc.entry);
            continue;
        }
        // The index returns the (up to 3) NEAREST containing procedures, nearest first. The old
        // scan returned the first 3 in hash-map order, so the sets agree only when <= 3 contain it.
        const want = @min(truth.items.len, 3);
        for (0..want) |k| try std.testing.expectEqual(truth.items[k], fast.items[k].proc.entry);
        if (truth.items.len <= 3) {
            var ss = [_]u64{ 0, 0, 0 };
            for (0..slow.count) |k| ss[k] = slow.items[k].proc.entry;
            std.mem.sort(u64, ss[0..slow.count], {}, std.sort.desc(u64));
            try std.testing.expectEqualSlices(u64, truth.items[0..want], ss[0..slow.count]);
        }
    }
    // Adding a procedure after a lookup must invalidate the index.
    try db.addProcedure(.{ .entry = addr + 1000, .size = 16, .name = null });
    try std.testing.expectEqual(@as(u64, addr + 1000), db.getProcedureContaining(addr + 1004).?.entry);
}

test "reverse string search resolves direct and verified page references once per procedure" {
    const t = std.testing;
    var db = Database.init(t.allocator, t.io);
    defer db.deinit();
    try db.addProcedure(.{ .entry = 0x1000, .size = 64, .name = "direct" });
    try db.addProcedure(.{ .entry = 0x2000, .size = 64, .name = "page" });
    try db.addProcedure(.{ .entry = 0x3000, .size = 12, .name = "stub" });
    try db.addString(.{ .address = 0x4060, .value = "Marker A", .length = 8 });
    try db.addString(.{ .address = 0x4070, .value = "Marker B", .length = 8 });
    try db.xrefs.addXref(0x1008, 0x4070, .string_ref);
    try db.xrefs.addXref(0x1004, 0x4060, .data_read);
    try db.xrefs.addXref(0x3000, 0x4060, .data_read);
    try db.xrefs.addXref(0x2000, 0x4000, .data_read);
    try db.xrefs.finalizeChecked();

    var query = types.SearchQuery{ .query_type = .string_refs, .pattern = "Marker" };
    const direct = try db.search(t.allocator, query);
    defer t.allocator.free(direct);
    try t.expectEqual(@as(usize, 1), direct.len);
    try t.expectEqualStrings("direct", direct[0].match_text);
    try t.expectEqualStrings("Marker A", direct[0].context.?);

    const ops = "x0, x0, #0x70";
    var add = types.Instruction{ .address = 0x2004, .bytes = &.{}, .mnemonic = "add", .operands = "", .operands_len = ops.len, .size = 4 };
    @memcpy(add.operands_buf[0..ops.len], ops);
    try db.addInstruction(add);
    query.pattern = "marker";
    query.case_insensitive = true;
    const both = try db.search(t.allocator, query);
    defer t.allocator.free(both);
    try t.expectEqual(@as(usize, 2), both.len);
    try t.expectEqualStrings("page", both[0].match_text);
    try t.expectEqualStrings("Marker B", both[0].context.?);
    try t.expectEqualStrings("direct", both[1].match_text);
    query.max_results = 1;
    const bounded = try db.search(t.allocator, query);
    defer t.allocator.free(bounded);
    try t.expectEqual(@as(usize, 1), bounded.len);
}
