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

// Copy each response out of the request arena and use the IDs returned by the server.
fn projectResult(a: std.mem.Allocator, store: *tools.DocumentStore, name: []const u8, args: anytype) !std.json.ObjectMap {
    const reply = try call(store, name, try json.stringify(a, args));
    defer std.testing.allocator.free(reply);
    const value = try std.json.parseFromSliceLeaky(std.json.Value, a, reply, .{ .allocate = .alloc_always });
    const row = value.object.get("results").?.array.items[0].object;
    try std.testing.expect(row.get("success").?.bool);
    return row.get("result").?.object;
}

fn roundTrip(a: std.mem.Allocator, store: *tools.DocumentStore, file: []const u8, project: []const u8, analyze: bool) !u64 {
    const opened = try projectResult(a, store, "load_binary", .{ .path = file, .options = .{ .analysis = analyze } });
    const id = opened.get("doc_id").?.integer;
    _ = try projectResult(a, store, "save_project", .{ .doc_id = id, .path = project });
    _ = try projectResult(a, store, "close_document", .{ .doc_id = id });
    const restored = try projectResult(a, store, "load_project", .{ .path = project });
    try std.testing.expect(!restored.contains("warning"));
    return @intCast(restored.get("doc_id").?.integer);
}

test "project restore uses the embedded ELF for both the digest and file offsets" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var store = tools.DocumentStore.init(t.allocator, io);
    defer store.deinit();

    // PBP with a MIPS ELF32 module and a trailing non-ELF section.
    var file: [40 + 92 + 8]u8 = @splat(0);
    @memcpy(file[0..4], "\x00PBP");
    for (0..7) |i| file[8 + i * 4] = 40;
    file[36] = 132;
    const elf = file[40..132];
    @memcpy(elf[0..7], "\x7fELF\x01\x01\x01");
    elf[16] = 2; // ET_EXEC
    elf[18] = 8; // EM_MIPS
    elf[20] = 1;
    std.mem.writeInt(u32, elf[24..28], 0x1000, .little);
    elf[28] = 52;
    elf[40] = 52;
    elf[42] = 32;
    elf[44] = 1;
    // PT_LOAD at file offset 84, virtual address 0x1000.
    for ([_]u32{ 1, 84, 0x1000, 0x1000, 8, 8, 5, 4 }, 0..) |word, i| {
        std.mem.writeInt(u32, elf[52 + i * 4 ..][0..4], word, .little);
    }
    @memcpy(elf[84..92], "\x08\x00\xe0\x03\x00\x00\x00\x00");
    try tmp.dir.writeFile(io, .{ .sub_path = "test.pbp", .data = &file });
    const source = try tmp.dir.realPathFileAlloc(io, "test.pbp", a);
    const project = try a.print("{s}.phora", .{source});
    const id = try roundTrip(a, &store, source, project, true);
    const entry = store.get(id).?;
    try t.expectEqualSlices(u8, elf, entry.doc.data);
    const bytes = try projectResult(a, &store, "read_bytes", .{ .doc_id = id, .address = 0x1000, .length = 8, .encoding = "hex_compact" });
    try t.expectEqualStrings("0800e00300000000", bytes.get("hex").?.string);
    _ = try projectResult(a, &store, "save_project", .{ .doc_id = id, .path = project });
    _ = try projectResult(a, &store, "close_document", .{ .doc_id = id });

    // Mutating only DATA.PSAR leaves the saved module identical.
    file[132] = 1;
    try tmp.dir.writeFile(io, .{ .sub_path = "test.pbp", .data = &file });
    const same = try projectResult(a, &store, "load_project", .{ .path = project });
    try t.expect(!same.contains("warning"));
    // Repacking can move the same image. A missing PSAR offset or one
    // equal to the module start both indicate an image extending to EOF.
    var repacked: [48 + 92]u8 = @splat(0);
    @memcpy(repacked[0..40], file[0..40]);
    @memcpy(repacked[48..], elf);
    repacked[32] = 48;
    for ([_]u8{ 0, 48 }) |end| {
        repacked[36] = end;
        try tmp.dir.writeFile(io, .{ .sub_path = "test.pbp", .data = &repacked });
        const moved = try projectResult(a, &store, "load_project", .{ .path = project });
        try t.expect(!moved.contains("warning"));
        const moved_entry = store.get(@intCast(moved.get("doc_id").?.integer)).?;
        try t.expectEqualSlices(u8, elf, moved_entry.doc.data);
    }

    // A changed or missing module must never silently point into the container.
    elf[84] ^= 1;
    try tmp.dir.writeFile(io, .{ .sub_path = "test.pbp", .data = &file });
    const changed = try projectResult(a, &store, "load_project", .{ .path = project });
    try t.expect(changed.contains("warning"));
    file[36] = 200;
    try tmp.dir.writeFile(io, .{ .sub_path = "test.pbp", .data = &file });
    const missing = try projectResult(a, &store, "load_project", .{ .path = project });
    try t.expect(missing.contains("warning"));
    try t.expectEqual(0, store.get(@intCast(missing.get("doc_id").?.integer)).?.doc.data.len);
}

test "project restore preserves PS-X EXE and metadata-only ZIP formats" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var store = tools.DocumentStore.init(t.allocator, io);
    defer store.deinit();

    var psx: [0x810]u8 = @splat(0);
    @memcpy(psx[0..8], "PS-X EXE");
    std.mem.writeInt(u32, psx[16..20], 4096, .little);
    std.mem.writeInt(u32, psx[24..28], 4096, .little);
    std.mem.writeInt(u32, psx[28..32], 16, .little);
    try tmp.dir.writeFile(io, .{ .sub_path = "psx", .data = &psx });
    const source = try tmp.dir.realPathFileAlloc(io, "psx", a);
    const project = try a.print("{s}.phora", .{source});
    const psx_entry = store.get(try roundTrip(a, &store, source, project, true)).?;
    try t.expectEqual(.psx_exe, psx_entry.doc.format);
    try t.expectEqual(.mips32, psx_entry.doc.arch);
    try t.expectEqual(4096, psx_entry.doc.entry_point);

    try tmp.dir.writeFile(io, .{ .sub_path = "archive", .data = "PK\x03\x04" });
    const archive = try tmp.dir.realPathFileAlloc(io, "archive", a);
    const zip_entry = store.get(try roundTrip(a, &store, archive, project, false)).?;
    try t.expectEqual(.zip, zip_entry.doc.format);
    try t.expect(zip_entry.doc.mapped_only);
}
