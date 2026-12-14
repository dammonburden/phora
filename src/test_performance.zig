//! Integration tests use real files and the dispatcher. A separate arena for
//! each request catches accidental dependencies on the previous request.
const std = @import("std");
const t = std.testing;
const tools = @import("tools.zig");
const json = @import("util/json.zig");
const McpServer = @import("server.zig").McpServer;
const Allocator = std.mem.Allocator;
const Store = tools.DocumentStore;
const Value = std.json.Value;
const bytes = [_]u8{ 0x20, 0, 0x80, 0x52, 0xc0, 3, 0x5f, 0xd6 }; // mov w0,1; ret
const opts = .{ .arch = "arm64", .base = 4096, .entry = 4096 };

fn request(a: Allocator, store: *Store, method: []const u8, args: anytype, expect_error: bool) !Value {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const ctx: tools.ToolContext = .{
        .io = t.io,
        .store = store,
        .session_id = try work.dupe(u8, "lifetime-check"),
        .allocator = work,
    };
    const params = try json.parseLeaky(Value, work, try json.stringify(work, args));
    const result = try tools.dispatch(ctx, method, params);
    if (result.is_error != expect_error) {
        std.debug.print("{s}: {s}\n", .{ method, result.json_response });
        return error.UnexpectedResponse;
    }
    return std.json.parseFromSliceLeaky(Value, a, result.json_response, .{ .allocate = .alloc_always });
}

fn item(v: Value) Value {
    return v.object.get("results").?.array.items[0];
}
fn call(a: Allocator, store: *Store, method: []const u8, args: anytype) !Value {
    const row = item(try request(a, store, method, args, false));
    try t.expect(row.object.get("success").?.bool);
    return row.object.get("result").?;
}
fn hit(v: Value) bool {
    const marker = item(v).object.get("metadata").?.object.get("cache_hit") orelse return false;
    return marker.bool;
}
fn id(v: Value) u64 {
    return @intCast(v.object.get("doc_id").?.integer);
}

test "load performance: ordered mixed batch, duplicate IDs, updated metadata and option-sensitive reuse" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var store = Store.init(t.allocator, t.io);
    defer store.deinit();
    store.pool.limit = 3;
    try tmp.dir.writeFile(t.io, .{ .sub_path = "one.bin", .data = &bytes });
    try tmp.dir.writeFile(t.io, .{ .sub_path = "two.bin", .data = &bytes });
    const one = try tmp.dir.realPathFileAlloc(t.io, "one.bin", a);
    const two = try tmp.dir.realPathFileAlloc(t.io, "two.bin", a);
    const missing = try a.print("{s}.missing", .{one});
    const paths = [_][]const u8{ one, missing, two, one };
    const batch = try request(a, &store, "load_binary", .{ .path = &paths, .options = opts }, false);
    const rows = batch.object.get("results").?.array.items;
    try t.expectEqual(paths.len, rows.len);
    for (rows, paths) |row, path| try t.expectEqualStrings(path, row.object.get("input").?.string);
    try t.expect(!rows[1].object.get("success").?.bool);
    const first = id(rows[0].object.get("result").?);
    try t.expect(first < id(rows[2].object.get("result").?));
    try t.expectEqual(first, id(rows[3].object.get("result").?));
    try t.expect(rows[3].object.get("result").?.object.get("already_loaded").?.bool);
    try t.expectEqual(@as(usize, 2), store.documents.count());
    const repeat = try call(a, &store, "load_binary", .{ .path = one, .options = opts });
    try t.expectEqual(first, id(repeat));
    const moved = try call(a, &store, "load_binary", .{ .path = one, .options = .{ .arch = "arm64", .base = 8192, .entry = 8192 } });
    try t.expect(first != id(moved));
    try tmp.dir.writeFile(t.io, .{ .sub_path = "one.bin", .data = &(bytes ++ bytes) });
    const replacement = try call(a, &store, "load_binary", .{ .path = one, .options = opts });
    try t.expect(first != id(replacement));
    try t.expectEqualSlices(u8, &bytes, store.get(first).?.doc.data);
    try t.expectEqualSlices(u8, &(bytes ++ bytes), store.get(id(replacement)).?.doc.data);
    try t.expectEqual(@as(usize, 4), store.sources.count());
    // Remove two older versions in a different order than they were added.
    // Closing them must leave the replacement at the same path reachable.
    _ = try call(a, &store, "close_document", .{ .doc_id = id(moved) });
    _ = try call(a, &store, "close_document", .{ .doc_id = first });
    try t.expectEqual(@as(usize, 2), store.sources.count());
    try t.expectEqual(id(replacement), id(try call(a, &store, "load_binary", .{ .path = one, .options = opts })));
    _ = try call(a, &store, "close_document", .{ .doc_id = id(replacement) });
    _ = try call(a, &store, "close_document", .{ .doc_id = id(rows[2].object.get("result").?) });
    try t.expectEqual(@as(usize, 0), store.sources.count());
    try t.expectEqual(@as(usize, 0), store.pool.active);
}

test "load performance: metadata preserves bytes, pending work may close before publication" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(t.io, .{ .sub_path = "preview.bin", .data = &bytes });
    const path = try tmp.dir.realPathFileAlloc(t.io, "preview.bin", a);
    var store = Store.init(t.allocator, t.io);
    defer store.deinit();
    const preview = try call(a, &store, "load_binary", .{ .path = path, .options = .{ .analysis = false } });
    try t.expectEqualStrings("metadata", preview.object.get("analysis_status").?.string);
    const mapping = id(preview);
    try t.expectEqualSlices(u8, &bytes, store.get(mapping).?.doc.data);
    try t.expectEqual(@as(usize, 0), store.get(mapping).?.db.xrefs.count());
    try t.expectEqual(@as(i64, bytes.len), preview.object.get("file_size").?.integer);
    try t.expectEqual(mapping, id(try call(a, &store, "load_binary", .{ .path = path, .options = .{ .analysis = false } })));
    const indexed = id(try call(a, &store, "load_binary", .{ .path = path }));
    try t.expect(indexed != mapping and !store.get(indexed).?.doc.mapped_only);
    try t.expectEqual(@as(usize, 2), store.sources.count());
    _ = try call(a, &store, "close_document", .{ .doc_id = mapping });
    try t.expectEqual(indexed, id(try call(a, &store, "load_binary", .{ .path = path })));
    _ = try call(a, &store, "close_document", .{ .doc_id = indexed });
    _ = try request(a, &store, "load_binary", .{ .path = path, .options = .{ .background = true, .analysis = false } }, true);
    _ = try request(a, &store, "load_binary", .{ .path = &[_][]const u8{path}, .options = .{ .background = true } }, true);
    const args = .{ .path = path, .options = .{ .arch = "arm64", .base = 4096, .entry = 4096, .background = true } };
    const pending = try call(a, &store, "load_binary", args);
    try t.expectEqualStrings("pending", pending.object.get("analysis_status").?.string);
    try t.expectEqual(id(pending), id(pending.object.get("next_call").?.object.get("arguments").?));
    const doc = .{ .doc_id = id(pending) };
    _ = try call(a, &store, "get_binary_context", doc);
    try store.background_jobs.await(t.io);
    try t.expectEqual(@as(usize, 0), store.pending.count());
    try t.expect(store.get(doc.doc_id) != null);
    const ready = try call(a, &store, "get_binary_context", doc);
    try t.expect(ready.object.get("analysis_status") == null);
    try t.expectEqual(doc.doc_id, id(try call(a, &store, "load_binary", args)));
    _ = try call(a, &store, "close_document", doc);
    const next = try call(a, &store, "load_binary", args);
    _ = try call(a, &store, "close_document", .{ .doc_id = id(next) });
    try store.background_jobs.await(t.io);
    try t.expectEqual(@as(usize, 0), store.pending.count());
    try t.expectEqual(@as(usize, 0), store.documents.count());
    try t.expectEqual(@as(usize, 0), store.sources.count());
    try t.expectEqual(@as(usize, 0), store.pool.active);
}

test "load performance: context lifetime, key ordering, annotations and parent revisions" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(t.io, .{ .sub_path = "cache.bin", .data = &bytes });
    const path = try tmp.dir.realPathFileAlloc(t.io, "cache.bin", a);
    var store = Store.init(t.allocator, t.io);
    defer store.deinit();
    const parent = id(try call(a, &store, "load_binary", .{ .path = path, .options = opts }));
    const args = .{ .doc_id = parent, .mode = "manifest", .max_chars = 16000 };
    const method = "get_binary_context";
    const cold = try request(a, &store, method, args, false);
    try t.expect(!hit(cold));
    const hot = try request(a, &store, method, .{ .max_chars = 16000, .mode = "manifest", .doc_id = "cache.bin" }, false);
    try t.expect(hit(hot));
    try t.expectEqualStrings(try json.stringify(a, item(cold).object.get("result").?), try json.stringify(a, item(hot).object.get("result").?));
    try t.expect(!hit(try request(a, &store, method, .{ .doc_id = parent, .mode = "full", .include_bytes = true }, false)));
    try t.expect(hit(try request(a, &store, method, .{ .doc_id = parent, .mode = "auto", .include_bytes = true }, false)));
    try t.expect(hit(try request(a, &store, method, .{ .doc_id = parent, .include_bytes = true }, false)));
    try t.expect(!hit(try request(a, &store, "get_remake_frontier", .{ .doc_id = parent }, false)));
    try t.expect(hit(try request(a, &store, "get_remake_frontier", .{ .doc_id = parent }, false)));
    _ = try call(a, &store, "mark_data_type", .{ .doc_id = parent, .address = 4096, .data_type = "int32" });
    const ann = store.get(parent).?.db.getAnnotations(4096)[0];
    try t.expectEqualStrings("int32", ann.value);
    try t.expectEqualStrings("lifetime-check", ann.session_id);
    try t.expect(!hit(try request(a, &store, method, args, false)));
    try t.expect(hit(try request(a, &store, method, args, false)));
    const child = id(try call(a, &store, "rebase_document", .{ .doc_id = parent, .new_base_address = 8192 }));
    try t.expectEqual(@as(usize, 1), store.rebased_views);
    try t.expectEqual(@as(usize, 1), store.sources.count());
    _ = try request(a, &store, "close_document", .{ .doc_id = parent }, true);
    const view_args = .{ .doc_id = child, .mode = "full", .include_bytes = true };
    const view = try call(a, &store, method, view_args);
    try t.expectEqual(child, id(view));
    try t.expectEqualStrings("0x2000", view.object.get("entry_point").?.string);
    try t.expectEqualStrings("0x2000", view.object.get("segments").?.array.items[0].object.get("start").?.string);
    try t.expectEqual(@as(i64, bytes.len), view.object.get("file_size").?.integer);
    try t.expect(hit(try request(a, &store, method, view_args, false)));
    const guided = try call(a, &store, method, .{ .doc_id = child, .mode = "frontier" });
    try t.expectEqualStrings("0x2000", guided.object.get("doc_summary").?.object.get("entry_point").?.string);
    _ = try call(a, &store, "annotate", .{ .doc_id = child, .operations = .{
        .{ .op = "set_name", .address = 8192, .value = "read_label" },
        .{ .op = "comment", .address = 8192, .value = "view comment" },
    } });
    try t.expectEqualStrings("view comment", store.get(child).?.db.getAnnotations(8192)[1].value);
    try t.expect(!hit(try request(a, &store, method, view_args, false)));
    _ = try call(a, &store, "close_document", .{ .doc_id = child });
    try t.expectEqual(@as(usize, 0), store.rebased_views);
    try t.expectEqualStrings("read_label", store.get(parent).?.db.getSymbolName(4096).?);
    try t.expect(!hit(try request(a, &store, method, args, false)));
    _ = try call(a, &store, "close_document", .{ .doc_id = parent });
    try t.expectEqual(@as(usize, 0), store.documents.count());
}

test "annotation tags: exact removal invalidates context and survives project reload" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(t.io, .{ .sub_path = "tags.bin", .data = &bytes });
    const path = try tmp.dir.realPathFileAlloc(t.io, "tags.bin", a);
    const project = try a.print("{s}.phora", .{path});
    var store = Store.init(t.allocator, t.io);
    defer store.deinit();
    const doc = id(try call(a, &store, "load_binary", .{ .path = path, .options = opts }));
    const db = &store.get(doc).?.db;
    const tag = .{ .op = "add_tag", .address = 4096, .value = "check" };
    const untag = .{ .op = "remove_tag", .address = 4096, .value = "check" };
    _ = try call(a, &store, "annotate", .{ .doc_id = doc, .operations = .{
        tag,
        .{ .op = "set_comment", .address = 4096, .value = "check" },
        .{ .op = "tag", .address = 4096, .value = "Check" },
        tag,
        .{ .op = "tag", .address = 4100, .value = "check" },
    } });
    const ctx = .{ .doc_id = doc, .mode = "manifest" };
    const method = "get_binary_context";
    _ = try call(a, &store, method, ctx);
    try t.expect(hit(try request(a, &store, method, ctx, false)));
    _ = try request(a, &store, "annotate", .{ .doc_id = doc, .operations = .{
        untag, .{ .op = "tag", .address = 0, .value = "invalid" },
    } }, true);
    try t.expectEqual(@as(usize, 4), db.getAnnotations(4096).len);
    try t.expect(hit(try request(a, &store, method, ctx, false)));

    const result = try call(a, &store, "annotate", .{ .doc_id = doc, .operations = .{untag} });
    try t.expectEqual(@as(i64, 1), result.object.get("applied").?.integer);
    try t.expect(!hit(try request(a, &store, method, ctx, false)));
    _ = try call(a, &store, "annotate", .{ .doc_id = doc, .operations = .{
        .{ .op = "untag", .address = 4096, .value = "check" },
    } });
    try t.expect(hit(try request(a, &store, method, ctx, false)));

    _ = try call(a, &store, "save_project", .{ .doc_id = doc, .path = project });
    _ = try call(a, &store, "close_document", .{ .doc_id = doc });
    const restored = id(try call(a, &store, "load_project", .{ .path = project }));
    const saved = &store.get(restored).?.db;
    const left = saved.getAnnotations(4096);
    try t.expectEqual(@as(usize, 2), left.len);
    try t.expect(left[0].kind == .comment and left[1].kind == .tag);
    try t.expectEqualStrings("check", left[0].value);
    try t.expectEqualStrings("Check", left[1].value);
    try t.expectEqualStrings("check", saved.getAnnotations(4100)[0].value);
}

test "load performance: batch name collisions use numeric IDs independent of worker order" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(t.io, "sub", .default_dir);
    try tmp.dir.writeFile(t.io, .{ .sub_path = "test.bin", .data = &bytes });
    try tmp.dir.writeFile(t.io, .{ .sub_path = "sub/test.bin", .data = &bytes });
    const left = try tmp.dir.realPathFileAlloc(t.io, "test.bin", a);
    const right = try tmp.dir.realPathFileAlloc(t.io, "sub/test.bin", a);
    var store = Store.init(t.allocator, t.io);
    defer store.deinit();
    store.pool.limit = 2;
    const args = .{ .path = &[_][]const u8{ left, right }, .options = opts };
    const rows = (try request(a, &store, "load_binary", args, false)).object.get("results").?.array.items;
    try t.expectEqual(@as(u64, 1), id(rows[0].object.get("result").?));
    const other = rows[1].object.get("result").?;
    try t.expectEqual(@as(u64, 2), id(other));
    try t.expect(std.mem.find(u8, other.object.get("note").?.string, "numeric doc_id") != null);
    _ = try request(a, &store, "get_binary_context", .{ .doc_id = "test.bin" }, true);
}

fn loadBatchRows(a: Allocator, server: *McpServer, sid: []const u8, paths: []const []const u8, changed: bool) ![]const Value {
    const body = try json.stringify(a, .{
        .jsonrpc = "2.0",
        .id = 2,
        .method = "tools/call",
        .params = .{ .name = "load_binary", .arguments = .{ .path = paths, .options = opts } },
    });
    const response = server.processRequest(body, sid);
    defer response.deinit();
    const messages = server.drainNotifications(sid);
    defer {
        for (messages) |msg| server.allocator.free(msg);
        if (messages.len != 0) server.allocator.free(messages);
    }
    try t.expectEqual(@as(usize, if (changed) 2 else 0), messages.len);
    for ([_][]const u8{ "notifications/tools/list_changed", "notifications/resources/list_changed" }) |method| {
        const sent = for (messages) |msg| {
            if (std.mem.find(u8, msg, method) != null) break true;
        } else false;
        try t.expectEqual(changed, sent);
    }

    const reply = try std.json.parseFromSliceLeaky(Value, a, response.body, .{ .allocate = .alloc_always });
    const batch = reply.object.get("result").?.object.get("structuredContent").?;
    const rows = batch.object.get("results").?.array.items;
    try t.expectEqual(paths.len, rows.len);
    for (rows, paths, 0..) |row, path, i| {
        try t.expectEqualStrings(path, row.object.get("input").?.string);
        const ms = row.object.get("metadata").?.object.get("execution_time_ms").?.integer;
        try t.expect(ms >= 0);
        for (paths[0..i]) |earlier| {
            if (std.mem.eql(u8, path, earlier)) {
                try t.expectEqual(@as(i64, 0), ms);
                break;
            }
        }
    }
    return rows;
}

test "load performance: mixed batch reuses rows and only notifies on publication" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(t.io, "sub", .default_dir);
    try tmp.dir.writeFile(t.io, .{ .sub_path = "same.bin", .data = &bytes });
    try tmp.dir.writeFile(t.io, .{ .sub_path = "sub/same.bin", .data = &bytes });
    const old = try tmp.dir.realPathFileAlloc(t.io, "same.bin", a);
    const fresh = try tmp.dir.realPathFileAlloc(t.io, "sub/same.bin", a);
    const missing = try a.print("{s}.missing", .{old});
    for ([_]usize{ 1, 3 }) |workers| {
        var server = McpServer.init(t.allocator, t.io, 0);
        defer server.deinit();
        server.store.pool.limit = workers;
        const init_response = server.processRequest(
            \\{"jsonrpc":"2.0","method":"initialize","id":1}
        , null);
        defer init_response.deinit();
        const sid = init_response.session_id.?;
        const initial = try loadBatchRows(a, &server, sid, &.{old}, true);
        const old_id = id(initial[0].object.get("result").?);

        // Duplicates before and after new work must not shift response slots.
        const rows = try loadBatchRows(a, &server, sid, &.{ old, old, missing, fresh, missing, fresh, fresh }, true);
        const new_id = id(rows[3].object.get("result").?);
        try t.expect(new_id > old_id);
        const collision = rows[3].object.get("result").?.object.get("note").?.string;
        try t.expect(std.mem.find(u8, collision, "numeric doc_id") != null);
        try t.expect(std.mem.endsWith(u8, collision, try a.print(" {d}.", .{old_id})));
        const failure = rows[2].object.get("error").?.string;
        try t.expect(failure.len != 0);
        for (rows, 0..) |row, i| {
            const result = row.object.get("result").?;
            if (i == 2 or i == 4) {
                try t.expect(!row.object.get("success").?.bool and result == .null);
                try t.expectEqualStrings(failure, row.object.get("error").?.string);
                continue;
            }
            try t.expect(row.object.get("success").?.bool);
            try t.expectEqual(if (i < 2) old_id else new_id, id(result));
            if (i == 3) {
                try t.expect(!result.object.contains("already_loaded"));
            } else {
                try t.expect(result.object.get("already_loaded").?.bool);
            }
            if (i > 3) try t.expectEqualStrings(collision, result.object.get("note").?.string);
        }
        const reused = try loadBatchRows(a, &server, sid, &.{ fresh, old, fresh }, false);
        for (reused, [_]u64{ new_id, old_id, new_id }) |row, expected| {
            const result = row.object.get("result").?;
            try t.expectEqual(expected, id(result));
            try t.expect(result.object.get("already_loaded").?.bool);
        }
        const failed = try loadBatchRows(a, &server, sid, &.{ missing, missing }, false);
        for (failed) |row| try t.expect(!row.object.get("success").?.bool);
        try t.expectEqual(@as(usize, 2), server.store.documents.count());
        try t.expectEqual(@as(usize, 2), server.store.sources.count());
    }
}

test "published document order breaks ties between identical exports" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var store = Store.init(t.allocator, t.io);
    defer store.deinit();
    var entries: [3]tools.DocumentEntry = undefined;
    for (&entries, [_]u64{ 90, 21, 7 }) |*entry, did| {
        entry.* = .{ .doc = .init(a, did, "module", &.{}), .db = .init(a, t.io) };
        if (did == 90) {
            try entry.db.addImport(.{ .address = 16, .name = "render_page" });
        } else {
            try entry.db.addSymbol(32, "render_page");
        }
        try store.put(entry);
    }
    const listing = try call(a, &store, "list_documents", .{});
    for (listing.array.items, [_]u64{ 7, 21, 90 }) |v, did| try t.expectEqual(did, id(v));
    const g = try call(a, &store, "get_dependency_graph", .{ .doc_id = 90 });
    const edges = g.object.get("edges").?.array.items;
    try t.expectEqual(@as(usize, 1), edges.len);
    try t.expectEqual(@as(i64, 7), edges[0].object.get("exporter").?.integer);
}

test "a large ordered batch retains all IDs beyond the default response size" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(t.io, .{ .sub_path = "batch.bin", .data = &bytes });
    const path = try tmp.dir.realPathFileAlloc(t.io, "batch.bin", a);
    const paths: [256][]const u8 = @splat(path);
    var store = Store.init(t.allocator, t.io);
    defer store.deinit();
    const result = try request(a, &store, "load_binary", .{ .path = &paths, .options = opts }, false);
    const rows = result.object.get("results").?.array.items;
    try t.expectEqual(paths.len, rows.len);
    for (rows) |row| try t.expectEqual(@as(u64, 1), id(row.object.get("result").?));
    try t.expectEqual(@as(usize, 1), store.documents.count());
}

test "load performance: an archive in a batch returns owned members in its own slot" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    // Stored ZIP local header with one native file. The fixture uses a
    // PS-X EXE so this test is independent of the host system's executables.
    const name = "lib/sample.exe";
    const size = 2048 + bytes.len;
    var archive: [30 + name.len + size]u8 = @splat(0);
    @memcpy(archive[0..4], "PK\x03\x04");
    std.mem.writeInt(u32, archive[18..22], size, .little);
    std.mem.writeInt(u32, archive[22..26], size, .little);
    std.mem.writeInt(u16, archive[26..28], name.len, .little);
    @memcpy(archive[30..][0..name.len], name);
    const member = archive[30 + name.len ..];
    @memcpy(member[0..8], "PS-X EXE");
    std.mem.writeInt(u32, member[16..20], 4096, .little);
    std.mem.writeInt(u32, member[24..28], 4096, .little);
    std.mem.writeInt(u32, member[28..32], bytes.len, .little);
    try tmp.dir.writeFile(t.io, .{ .sub_path = "bundle.zip", .data = &archive });
    try tmp.dir.writeFile(t.io, .{ .sub_path = "plain.bin", .data = &bytes });
    const zip = try tmp.dir.realPathFileAlloc(t.io, "bundle.zip", a);
    const plain = try tmp.dir.realPathFileAlloc(t.io, "plain.bin", a);
    var store = Store.init(t.allocator, t.io);
    defer store.deinit();
    store.pool.limit = 3;
    const args = .{ .path = &[_][]const u8{ zip, plain, zip } };
    const rows = (try request(a, &store, "load_binary", args, false)).object.get("results").?.array.items;
    try t.expectEqual(@as(usize, 3), rows.len);
    const first = item(rows[0].object.get("result").?).object.get("result").?;
    const repeated = item(rows[2].object.get("result").?).object.get("result").?;
    try t.expectEqual(id(first), id(repeated));
    try t.expect(rows[2].object.get("result").?.object.get("already_loaded").?.bool);
    try t.expectEqual(@as(usize, 2), store.documents.count());
    try t.expectEqualSlices(u8, member, store.get(id(first)).?.doc.data);
    try t.expectEqualSlices(u8, &bytes, store.get(id(rows[1].object.get("result").?)).?.doc.data);

    // A failed archive has a JSON body even when it added no documents.
    // Mix a rejected entry with a valid one to check both notification cases.
    const short_size = 4;
    var rejected: [30 + name.len + short_size]u8 = archive[0 .. 30 + name.len + short_size].*;
    std.mem.writeInt(u32, rejected[18..22], short_size, .little);
    std.mem.writeInt(u32, rejected[22..26], short_size, .little);
    @memcpy(rejected[30 + name.len ..], "\x7fELF");
    try tmp.dir.writeFile(t.io, .{ .sub_path = "bad.zip", .data = &rejected });
    try tmp.dir.writeFile(t.io, .{ .sub_path = "partial.zip", .data = &(rejected ++ archive) });
    const bad = try tmp.dir.realPathFileAlloc(t.io, "bad.zip", a);
    const partial = try tmp.dir.realPathFileAlloc(t.io, "partial.zip", a);
    var server = McpServer.init(t.allocator, t.io, 0);
    defer server.deinit();
    const init_response = server.processRequest(
        \\{"jsonrpc":"2.0","method":"initialize","id":1}
    , null);
    defer init_response.deinit();
    const sid = init_response.session_id.?;
    const failed = try loadBatchRows(a, &server, sid, &.{ bad, bad }, false);
    try t.expectEqual(@as(usize, 0), server.store.documents.count());
    for (failed) |row| {
        try t.expect(!row.object.get("success").?.bool);
        try t.expect(!row.object.get("result").?.object.contains("already_loaded"));
    }
    const mixed = try loadBatchRows(a, &server, sid, &.{ partial, partial }, true);
    try t.expectEqual(@as(usize, 1), server.store.documents.count());
    for (mixed, 0..) |row, i| {
        try t.expect(!row.object.get("success").?.bool);
        const report = row.object.get("result").?;
        try t.expectEqual(i == 1, report.object.contains("already_loaded"));
        const members = report.object.get("results").?.array.items;
        try t.expectEqual(@as(usize, 2), members.len);
        try t.expect(!members[0].object.get("success").?.bool);
        try t.expect(members[1].object.get("success").?.bool);
        try t.expect(server.store.get(id(members[1].object.get("result").?)) != null);
    }
}
