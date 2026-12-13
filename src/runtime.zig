const std = @import("std");

pub const version = "7.18.0";

pub fn awakeMillis(io: std.Io) i64 {
    return std.Io.Timestamp.now(io, .awake).toMilliseconds();
}

/// Set once at startup, before workers exist. Slow operations still show
/// progress without writing a dozen stderr lines for every tiny file.
pub var trace_loads = false;

pub fn logLoadPhase(io: std.Io, name: []const u8, start_ms: i64) void {
    if (@import("builtin").is_test) return;
    const elapsed = awakeMillis(io) - start_ms;
    if (trace_loads or elapsed >= 500)
        std.debug.print("[phora load] phase={s} elapsed={d}ms\n", .{ name, elapsed });
}

pub fn realMillis(io: std.Io) i64 {
    return std.Io.Timestamp.now(io, .real).toMilliseconds();
}

/// Physical memory footprint of this process in bytes, or null when unavailable.
/// The macOS load budget uses this value because malloc can keep reusable pages
/// resident after close_document even as the process footprint drops.
pub fn footprintBytes() ?u64 {
    if (@import("builtin").os.tag != .macos) return null;
    var info: std.c.task_vm_info_data_t = undefined;
    var count: std.c.mach_msg_type_number_t = std.c.TASK.VM.INFO_COUNT;
    if (std.c.task_info(std.c.mach_task_self(), std.c.TASK.VM.INFO, @ptrCast(&info), &count) != 0) return null;
    return info.phys_footprint;
}

/// Installed physical memory in bytes (macOS `hw.memsize`), or null.
pub fn physicalMemoryBytes() ?u64 {
    if (@import("builtin").os.tag != .macos) return null;
    var value: u64 = 0;
    var len: usize = @sizeOf(u64);
    if (std.c.sysctlbyname("hw.memsize", &value, &len, null, 0) != 0) return null;
    return value;
}

/// Ask macOS malloc to return unused pages to the OS after closing a document.
/// Other platforms leave reclamation to the allocator.
pub fn releaseFreeMemory() void {
    if (@import("builtin").os.tag != .macos) return;
    _ = malloc_zone_pressure_relief(null, 0);
}
extern "c" fn malloc_zone_pressure_relief(zone: ?*anyopaque, goal: usize) usize;
