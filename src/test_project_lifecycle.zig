// Every tool call destroys its own request arena. Check that restored names
// survive and that closing a document frees memory through its owner.
const std = @import("std");
const tools = @import("tools.zig");
const json = @import("util/json.zig");

const io = std.testing.io;

fn call(store: *tools.DocumentStore, name: []const u8, args_json: []const u8) ![]u8 {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit(); // the request arena dies with the request
    const a = arena.allocator();
    const params = try std.json.parseFromSlice(std.json.Value, a, args_json, .{});
    const ctx = tools.ToolContext{ .io = io, .store = store, .session_id = "lifecycle-test", .allocator = a };
    const result = try tools.dispatch(ctx, name, params.value);
    try std.testing.expect(!result.is_error);
    // Copy out before the arena is freed.
    return std.testing.allocator.dupe(u8, result.json_response);
}

test "load_project document survives its request and closes cleanly" {
    var safe: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    // Leak counts are not checked here (other load paths still leave some allocations to process
    // exit); invalid frees and double frees still panic inside SafeAllocator.
    defer _ = safe.deinitLog(false);
    var store = tools.DocumentStore.init(safe.allocator(), io);
    defer store.documents.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "ls.phora", .data = "" }); // save_project overwrites it
    const project = try tmp.dir.realPathFileAlloc(io, "ls.phora", std.testing.allocator);
    defer std.testing.allocator.free(project);

    const r1 = try call(&store, "load_binary", "{\"path\":\"/bin/ls\"}");
    std.testing.allocator.free(r1);
    const save_args = try std.testing.allocator.print("{{\"doc_id\":1,\"path\":\"{s}\"}}", .{project});
    defer std.testing.allocator.free(save_args);
    std.testing.allocator.free(try call(&store, "save_project", save_args));

    const load_args = try std.testing.allocator.print("{{\"path\":\"{s}\"}}", .{project});
    defer std.testing.allocator.free(load_args);
    std.testing.allocator.free(try call(&store, "load_project", load_args));

    // Several later requests on the restored document: its names must still be intact after the
    // load_project request arena is gone (they used to point into it).
    const restored = store.get(2) orelse return error.RestoredDocMissing;
    try std.testing.expect(restored.doc.segments.len > 0);
    var saw_text = false;
    for (restored.doc.segments) |seg| {
        if (std.mem.eql(u8, seg.name, "__TEXT")) saw_text = true;
        for (seg.sections) |sec| try std.testing.expect(std.unicode.utf8ValidateSlice(sec.name));
    }
    try std.testing.expect(saw_text);
    try std.testing.expect(restored.doc.imports.items.len > 0);
    for (restored.doc.imports.items) |imp| try std.testing.expect(imp.name.len > 0 and imp.name[0] == '_');
    std.testing.allocator.free(try call(&store, "get_segments", "{\"doc_id\":2}"));
    std.testing.allocator.free(try call(&store, "get_imports", "{\"doc_id\":2,\"max_results\":5}"));

    // Closing it used to free arena memory with the store allocator.
    std.testing.allocator.free(try call(&store, "close_document", "{\"doc_id\":2}"));
    std.testing.allocator.free(try call(&store, "close_document", "{\"doc_id\":1}"));
}

test "load_project rejects a project whose top level is not a JSON object" {
    var safe: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    defer _ = safe.deinitLog(false);
    var store = tools.DocumentStore.init(safe.allocator(), io);
    defer store.documents.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "array.phora", .data = "[1,2,3]" });
    const p = try tmp.dir.realPathFileAlloc(io, "array.phora", std.testing.allocator);
    defer std.testing.allocator.free(p);

    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const args = try a.print("{{\"path\":\"{s}\"}}", .{p});
    const params = try std.json.parseFromSlice(std.json.Value, a, args, .{});
    const ctx = tools.ToolContext{ .io = io, .store = &store, .session_id = "lifecycle-test", .allocator = a };
    const result = try tools.dispatch(ctx, "load_project", params.value);
    try std.testing.expect(result.is_error);
}
