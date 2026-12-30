//! Platform abstraction layer for process memory access.

// Copyright (C) 2026 brkzlr <brksys@icloud.com>
//
// This file is part of Libmemscan.
//
// Libmemscan is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

const std = @import("std");
const builtin = @import("builtin");

pub const ScanLevel = enum {
    /// Every readable region, including read-only mappings.
    ALL,
    /// Every readable AND writable region.
    ALL_RW,
    /// Heap, stack, and executable (mapped binary) regions only.
    HEAP_STACK_EXE,
    /// heap_stack_exe plus anonymous (BSS-like) regions.
    HEAP_STACK_EXE_BSS,
};

pub const RegionKind = enum {
    MISC,
    CODE,
    EXE,
    HEAP,
    STACK,
};

/// Permission flags for a memory region.
pub const RegionFlags = packed struct(u8) {
    read: bool,
    write: bool,
    exec: bool,
    shared: bool,
    private: bool,
    _pad: u3 = 0,
};

/// A module loaded in the target process.
pub const ModuleBase = struct {
    name: []const u8,
    base: usize,
    size: usize,
};

/// A single mappable memory region from the target process.
/// Owns its `filename` slice, caller must free via the same allocator
/// that was passed to `readRegions`.
pub const Region = struct {
    /// Start address inside the target process address space.
    start: usize,
    size: usize,
    kind: RegionKind,
    flags: RegionFlags,
    /// Load address of the ELF/Mach-O executable this region belongs to.
    load_addr: usize,
    /// Unique sequential ID assigned during enumeration.
    id: u32,
    /// Path of the backing file, empty string if anonymous.
    filename: []const u8,

    pub fn deinit(self: *Region, allocator: std.mem.Allocator) void {
        allocator.free(self.filename);
    }
};

pub const ProcessError = error{
    AttachFailed,
    ReadFailed,
    WriteFailed,
    RegionEnumFailed,
    TooManyRegions,
};

const PlatformBackend = switch (builtin.target.os.tag) {
    .linux => LinuxBackend,
    .macos => MacOSBackend,
    else => @compileError("Unsupported platform: " ++ @tagName(builtin.target.os.tag)),
};

pub const ProcessHandle = struct {
    io: std.Io,
    pid: std.posix.pid_t,
    backend: PlatformBackend,

    /// Open a handle to `pid`. Must be paired with `deinit()`.
    pub fn attach(io: std.Io, pid: std.posix.pid_t) ProcessError!ProcessHandle {
        return .{
            .io = io,
            .pid = pid,
            .backend = try PlatformBackend.attach(io, pid),
        };
    }

    pub fn deinit(self: *ProcessHandle) void {
        self.backend.deinit(self.io);
    }

    /// Read `buf.len` bytes from `addr` in the target process into `buf`.
    /// Returns the number of bytes actually read (may be less at region edges).
    pub fn read(self: *ProcessHandle, addr: usize, buf: []u8) ProcessError!usize {
        return self.backend.read(self.io, addr, buf);
    }

    /// Write `data` to `addr` in the target process.
    pub fn write(self: *ProcessHandle, addr: usize, data: []const u8) ProcessError!void {
        return self.backend.write(self.io, addr, data);
    }

    /// Enumerate all memory regions of the process, filtered by `level`.
    /// Caller owns the returned slice and must call `deinit()` on each Region.
    pub fn readRegions(self: *ProcessHandle, allocator: std.mem.Allocator, level: ScanLevel) ProcessError![]Region {
        return self.backend.readRegions(self.io, self.pid, allocator, level);
    }

    /// Enumerate the loaded ELF and PE images, each up to the end of its anonymous parts like .bss.
    /// `arena` also keeps the maps content the names borrow from.
    pub fn readModules(self: *ProcessHandle, arena: std.mem.Allocator) ProcessError![]ModuleBase {
        if (builtin.target.os.tag != .linux) return &.{};
        return self.backend.readModules(self.io, self.pid, arena);
    }
};

/// Returns true if this region should be included at the given scan level.
fn isUsefulRegion(region_kind: RegionKind, flags: RegionFlags, filename: []const u8, exe_name: []const u8, level: ScanLevel) bool {
    if (level != .ALL and !flags.write) {
        return false;
    }

    return switch (level) {
        .ALL, .ALL_RW => true,

        .HEAP_STACK_EXE_BSS => {
            // anonymous regions (BSS-like) are included
            if (filename.len == 0) {
                return true;
            }
            return isRegionHeapStackOrExe(region_kind, filename, exe_name);
        },

        .HEAP_STACK_EXE => isRegionHeapStackOrExe(region_kind, filename, exe_name),
    };
}

inline fn isRegionHeapStackOrExe(region_kind: RegionKind, filename: []const u8, exe_name: []const u8) bool {
    return region_kind == .HEAP or
        region_kind == .STACK or
        region_kind == .EXE or
        std.mem.eql(u8, filename, exe_name);
}

// ---------------------------------------------------------------------------
// Linux
// ---------------------------------------------------------------------------

/// Parsed fields from a single /proc/pid/maps line.
const MapsLine = struct {
    start: usize,
    end: usize,
    offset: usize,
    flags: RegionFlags,
    pathname: []const u8, // is a slice into the original line buffer
};

/// Parse one line from /proc/pid/maps.
/// Returns null if the line is malformed or has fewer than 5 fields.
///
/// Format: start-end perms offset dev inode [pathname]
/// Example: 7f1234000000-7f1234001000 r-xp 00000000 08:01 12345 /lib/libc.so.6
fn parseMapsLine(line: []const u8) ?MapsLine {
    var it = std.mem.tokenizeScalar(u8, line, ' ');

    // field 1: "start-end"
    const addr_field = it.next() orelse return null;
    const dash = std.mem.findScalar(u8, addr_field, '-') orelse return null;
    const start = std.fmt.parseUnsigned(usize, addr_field[0..dash], 16) catch return null;
    const end = std.fmt.parseUnsigned(usize, addr_field[dash + 1 ..], 16) catch return null;

    // field 2: "rwxp" permissions
    const perms = it.next() orelse return null;
    if (perms.len < 4) return null;
    const flags = RegionFlags{
        .read = perms[0] == 'r',
        .write = perms[1] == 'w',
        .exec = perms[2] == 'x',
        .shared = perms[3] == 's',
        .private = perms[3] == 'p',
    };

    // fields 3-5: offset, dev, inode
    const offset = std.fmt.parseUnsigned(usize, it.next() orelse return null, 16) catch return null;
    _ = it.next() orelse return null; // dev
    _ = it.next() orelse return null; // inode

    // field 6 (optional): pathname
    // remainder of the line after the inode field, trimmed
    const pathname = std.mem.trim(u8, it.rest(), " \t");

    return .{
        .start = start,
        .end = end,
        .offset = offset,
        .flags = flags,
        .pathname = pathname,
    };
}

const LinuxBackend = struct {
    /// File descriptor for /proc/<pid>/mem — opened once on attach.
    mem_fd: std.Io.File,

    const PeImageSpan = struct {
        base: usize,
        end: usize,
        kind: RegionKind,
        filename: []const u8, // borrows from the maps content buffer
    };

    /// Detect a PE image mapped by WINE starting at this region.
    /// WINE copies most PE sections into anonymous memory since their file offsets are rarely page-aligned,
    /// but it always maps the header page from the file at offset 0.
    fn detectPeImageSpan(self: *LinuxBackend, io: std.Io, parsed: MapsLine, next_line: ?[]const u8) ?PeImageSpan {
        if (parsed.pathname.len == 0 or parsed.pathname[0] != '/' or parsed.offset != 0) return null;
        if (!parsed.flags.read or parsed.end <= parsed.start) return null;

        var header: [0x1000]u8 = undefined;
        const slice_size = parsed.end - parsed.start;
        const nread = self.read(io, parsed.start, header[0..@min(slice_size, header.len)]) catch return null;

        // DOS header: "MZ" magic with e_lfanew (the PE signature offset) at 0x3C.
        if (nread < 0x40 or header[0] != 'M' or header[1] != 'Z') return null;
        const pe_offset = std.mem.readInt(u32, header[0x3C..0x40], .little);
        if (pe_offset >= nread or nread - pe_offset < 0x58) return null;

        const pe = header[pe_offset..];
        if (!std.mem.eql(u8, pe[0..4], "PE\x00\x00")) return null;

        // Optional header magic: 0x10B (PE32) or 0x20B (PE32+).
        // SizeOfImage and SizeOfHeaders sit at the same offsets in both variants.
        const optional_magic = std.mem.readInt(u16, pe[0x18..0x1A], .little);
        if (optional_magic != 0x10B and optional_magic != 0x20B) return null;
        const size_of_image = std.mem.readInt(u32, pe[0x50..0x54], .little);
        const size_of_headers = std.mem.readInt(u32, pe[0x54..0x58], .little);

        // Mappings bigger than the headers are whole PE files mmap'd as plain data (Mono assemblies for example), not loaded images.
        // Exception: DEP-off processes (exes without NX_COMPAT) map the header page as executable,
        // so the kernel merges it with the leading non-writable sections into one VMA ending exactly at the first writable section boundary.
        if (slice_size > std.mem.alignForward(u64, size_of_headers, std.heap.pageSize())) {
            if (!parsed.flags.exec) return null;
            const continuation = parseMapsLine(next_line orelse return null) orelse return null;
            if (continuation.start != parsed.end or !continuation.flags.write or continuation.offset != slice_size or
                !std.mem.eql(u8, continuation.pathname, parsed.pathname)) return null;
            // IMAGE_SECTION_HEADER entries follow the optional header: VirtualAddress at 0x0C, Characteristics at 0x24.
            var section: usize = pe_offset + 0x18 + std.mem.readInt(u16, pe[0x14..0x16], .little);
            const boundary = for (0..std.mem.readInt(u16, pe[0x06..0x08], .little)) |_| {
                if (section + 0x28 > nread) return null;
                if (std.mem.readInt(u32, header[section + 0x24 ..][0..4], .little) & 0x80000000 != 0) // IMAGE_SCN_MEM_WRITE
                    break std.mem.readInt(u32, header[section + 0x0C ..][0..4], .little);
                section += 0x28;
            } else return null;
            if (slice_size != std.mem.alignForward(u64, boundary, std.heap.pageSize())) return null;
        }
        const image_end = parsed.start +| size_of_image;
        if (image_end <= parsed.end) return null;

        return .{
            .base = parsed.start,
            .end = image_end,
            .kind = if (std.ascii.endsWithIgnoreCase(parsed.pathname, ".exe")) .EXE else .CODE,
            .filename = parsed.pathname,
        };
    }

    fn attach(io: std.Io, pid: std.posix.pid_t) ProcessError!LinuxBackend {
        var path_buf: [64]u8 = undefined;
        const path = std.mem.print(&path_buf, "/proc/{d}/mem", .{pid}) catch return ProcessError.AttachFailed;

        const file = std.Io.Dir.openFileAbsolute(io, path, .{ .mode = .read_write }) catch return ProcessError.AttachFailed;

        return .{ .mem_fd = file };
    }

    fn deinit(self: *LinuxBackend, io: std.Io) void {
        self.mem_fd.close(io);
    }

    fn read(self: *LinuxBackend, io: std.Io, addr: usize, buf: []u8) ProcessError!usize {
        var nread: usize = 0;

        while (nread < buf.len) {
            const ret = self.mem_fd.readPositional(io, &.{buf[nread..]}, addr + nread) catch {
                return if (nread == 0) ProcessError.ReadFailed else nread;
            };

            if (ret == 0) break;
            nread += ret;
        }

        return nread;
    }

    fn write(self: *LinuxBackend, io: std.Io, addr: usize, data: []const u8) ProcessError!void {
        var offset: usize = 0;
        while (offset < data.len) {
            const n = self.mem_fd.writePositional(io, &.{data[offset..]}, addr + offset) catch return ProcessError.WriteFailed;
            if (n == 0) return ProcessError.WriteFailed;
            offset += n;
        }
    }

    fn readMaps(io: std.Io, pid: std.posix.pid_t, allocator: std.mem.Allocator) ProcessError![]u8 {
        var path_buf: [64]u8 = undefined;
        const maps_path = std.mem.print(&path_buf, "/proc/{d}/maps", .{pid}) catch return ProcessError.RegionEnumFailed;

        const maps_file = std.Io.Dir.openFileAbsolute(io, maps_path, .{}) catch return ProcessError.RegionEnumFailed;
        defer maps_file.close(io);

        // Read the entire maps file up front, then split by newline.
        // The limit fits the kernel's default of 65530 mappings at up to 160 bytes a line.
        var reader_buf: [4096]u8 = undefined;
        // /proc/<pid>/maps is a procfs text stream; use the streaming reader
        // rather than positional reads to avoid procfs-specific read quirks.
        var reader = maps_file.readerStreaming(io, &reader_buf);
        return reader.interface.allocRemaining(allocator, .limited(10 * 1024 * 1024)) catch |err| return switch (err) {
            error.StreamTooLong => ProcessError.TooManyRegions,
            else => ProcessError.RegionEnumFailed,
        };
    }

    fn readModules(self: *LinuxBackend, io: std.Io, pid: std.posix.pid_t, arena: std.mem.Allocator) ProcessError![]ModuleBase {
        const page_size = std.heap.pageSize();
        var modules: std.ArrayList(ModuleBase) = .empty;
        var end: usize = 0;
        var lines = std.mem.splitScalar(u8, try readMaps(io, pid, arena), '\n');
        next_line: while (lines.next()) |line| {
            const parsed = parseMapsLine(line) orelse continue;
            if (parsed.start < end) continue;
            // WINE's own files would flood the results with chains no game needs.
            for ([_][]const u8{ "/wine/x86_64-", "/wine/i386-", "/drive_c/windows/" }) |part| if (std.mem.find(u8, parsed.pathname, part) != null) continue :next_line;

            if (self.detectPeImageSpan(io, parsed, lines.peek())) |span| {
                end = span.end;
            } else {
                // A loaded ELF image has more than one mapping of its file.
                const next = parseMapsLine(lines.peek() orelse break) orelse continue;
                if (parsed.offset != 0 or !std.mem.startsWith(u8, parsed.pathname, "/") or !std.mem.eql(u8, next.pathname, parsed.pathname)) continue;

                var buffer: [0x1000]u8 = undefined;
                const nread = self.read(io, parsed.start, &buffer) catch continue;
                var reader = std.Io.Reader.fixed(buffer[0..nread]);
                const header = std.elf.Header.read(&reader) catch continue;
                if (header.phoff > nread) continue;

                var bias: ?u64 = null;
                var image_end = parsed.end;
                var is_loaded = false;
                var segments = header.iterateProgramHeadersBuffer(buffer[0..nread]);
                while (segments.next() catch null) |segment| {
                    if (segment.type != .LOAD) continue;
                    // Only position dependent images don't start at 0.
                    if (bias == null) bias = parsed.start -% (segment.vaddr -% segment.offset);
                    const address = bias.? +% segment.vaddr;
                    image_end = @max(image_end, address +| segment.memsz);
                    // A whole file mapped as plain data can end where the last segment does, but that one is writable.
                    if (!segment.flags.W and parsed.end -% (address +% segment.filesz) < page_size) is_loaded = true;
                }
                if (!is_loaded) continue;
                end = std.mem.alignBackward(usize, image_end +| (page_size - 1), page_size);
            }
            modules.append(arena, .{ .name = std.Io.Dir.path.basename(parsed.pathname), .base = parsed.start, .size = end - parsed.start }) catch return ProcessError.RegionEnumFailed;
        }
        return modules.items;
    }

    fn readRegions(self: *LinuxBackend, io: std.Io, pid: std.posix.pid_t, allocator: std.mem.Allocator, level: ScanLevel) ProcessError![]Region {
        // resolve the executable path via /proc/<pid>/exe
        var exe_path_buf: [64]u8 = undefined;
        const exe_link_path = std.mem.print(&exe_path_buf, "/proc/{d}/exe", .{pid}) catch return ProcessError.RegionEnumFailed;

        var exe_name_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
        const exe_name_len = std.Io.Dir.readLinkAbsolute(io, exe_link_path, &exe_name_buf) catch 0;
        const exe_name = exe_name_buf[0..exe_name_len];

        const maps_content = try readMaps(io, pid, allocator);
        defer allocator.free(maps_content);

        var regions: std.ArrayList(Region) = .empty;
        errdefer {
            for (regions.items) |*r| {
                r.deinit(allocator);
            }
            regions.deinit(allocator);
        }

        // ELF tracking
        var code_regions: u32 = 0;
        var exe_regions: u32 = 0;
        var prev_end: usize = 0;
        var load_addr: usize = 0;
        var exe_load: usize = 0;
        var is_exe: bool = false;
        var bin_name: []const u8 = "";
        var region_id: u32 = 0;

        // WINE PE image tracking, see detectPeImageSpan.
        var pe_span: ?PeImageSpan = null;

        var lines = std.mem.splitScalar(u8, maps_content, '\n');
        while (lines.next()) |line| {
            if (line.len == 0) {
                continue;
            }

            const parsed = parseMapsLine(line) orelse continue;
            if (pe_span) |span| {
                // The span ends at the image end or at a mapping of a different file inside it.
                if (parsed.start >= span.end or
                    (parsed.pathname.len > 0 and !std.mem.eql(u8, parsed.pathname, span.filename)))
                {
                    pe_span = null;
                }
            }
            if (pe_span == null) pe_span = self.detectPeImageSpan(io, parsed, lines.peek());

            // File offsets let all mapped slices of the same ELF image share one load address.
            var region_load_addr = if (parsed.pathname.len > 0 and parsed.offset <= parsed.start)
                parsed.start - parsed.offset
            else
                parsed.start;

            if (code_regions > 0) {
                const same_file = parsed.pathname.len > 0 and std.mem.eql(u8, parsed.pathname, bin_name);
                const consecutive = parsed.pathname.len == 0 and parsed.start == prev_end;

                if (parsed.flags.exec or (!same_file and !consecutive) or code_regions >= 4) {
                    code_regions = 0;
                    is_exe = false;
                    if (exe_regions > 1) {
                        exe_regions = 0;
                    }
                } else {
                    code_regions += 1;
                    region_load_addr = load_addr;
                    if (is_exe) {
                        exe_regions += 1;
                    }
                }
            }

            if (code_regions == 0) {
                if (parsed.flags.exec and parsed.pathname.len > 0) {
                    code_regions = 1;
                    load_addr = region_load_addr;
                    if (std.mem.eql(u8, parsed.pathname, exe_name)) {
                        exe_regions = 1;
                        exe_load = load_addr;
                        is_exe = true;
                    }
                    bin_name = parsed.pathname;
                } else if (exe_regions == 1 and parsed.pathname.len > 0 and std.mem.eql(u8, parsed.pathname, exe_name)) {
                    exe_regions += 1;
                    code_regions = exe_regions;
                    load_addr = exe_load;
                    region_load_addr = load_addr;
                    is_exe = true;
                    bin_name = parsed.pathname;
                }

                if (exe_regions < 2) load_addr = region_load_addr;
            }

            prev_end = parsed.end;

            if (!parsed.flags.read or parsed.end <= parsed.start) {
                continue;
            }

            // Regions inside a PE image span inherit its identity,
            // as their own pathname/offset data is unreliable under WINE's PE mapping scheme.
            var region_filename = parsed.pathname;
            if (pe_span) |span| {
                region_load_addr = span.base;
                // .exe images only, so anonymous DLL slices keep their BSS-like scan level inclusion.
                if (span.kind == .EXE and region_filename.len == 0) region_filename = span.filename;
            }

            const region_kind: RegionKind = blk: {
                if (pe_span) |span| break :blk span.kind;
                if (is_exe) break :blk .EXE;
                if (code_regions > 0) break :blk .CODE;
                if (std.mem.eql(u8, parsed.pathname, "[heap]")) break :blk .HEAP;
                if (std.mem.eql(u8, parsed.pathname, "[stack]")) break :blk .STACK;
                break :blk .MISC;
            };

            if (!isUsefulRegion(region_kind, parsed.flags, region_filename, exe_name, level))
                continue;

            const filename_copy = allocator.dupe(u8, region_filename) catch return ProcessError.RegionEnumFailed;

            regions.append(allocator, .{
                .start = parsed.start,
                .size = parsed.end - parsed.start,
                .kind = region_kind,
                .flags = parsed.flags,
                .load_addr = region_load_addr,
                .id = region_id,
                .filename = filename_copy,
            }) catch return ProcessError.RegionEnumFailed;

            region_id += 1;
        }

        // Earlier non-executable mappings of an ELF image can be seen before
        // the executable slice that identifies the module.
        for (regions.items) |*region| {
            if (region.kind != .MISC or region.filename.len == 0) continue;

            for (regions.items) |candidate| {
                if (candidate.kind != .EXE and candidate.kind != .CODE) continue;
                if (candidate.load_addr != region.load_addr) continue;
                if (!std.mem.eql(u8, candidate.filename, region.filename)) continue;

                region.kind = candidate.kind;
                break;
            }
        }

        return regions.toOwnedSlice(allocator) catch return ProcessError.RegionEnumFailed;
    }
};

// ---------------------------------------------------------------------------
// MacOS
// ---------------------------------------------------------------------------

const darwin = std.posix.system;

extern "c" fn proc_pidpath(pid: c_int, buffer: [*]u8, buffersize: u32) c_int;
extern "c" fn proc_regionfilename(pid: c_int, address: u64, buffer: [*]u8, buffersize: u32) c_int;

// TODO: Use zig darwin's version if/when this PR (https://codeberg.org/ziglang/zig/pulls/36042) gets upstreamed.
extern "c" fn mach_vm_read_overwrite(
    target_task: darwin.vm_map_read_t,
    address: darwin.mach_vm_address_t,
    size: darwin.mach_vm_size_t,
    data: darwin.mach_vm_address_t,
    outsize: *darwin.mach_vm_size_t,
) darwin.kern_return_t;

const MacOSBackend = struct {
    target_task: darwin.mach_port_t,

    fn attach(_: std.Io, pid: std.posix.pid_t) ProcessError!MacOSBackend {
        var target_task: darwin.mach_port_t = undefined;
        const kern_result = darwin.task_for_pid(darwin.mach_task_self(), pid, &target_task);

        if (kern_result != 0) return ProcessError.AttachFailed;

        return .{ .target_task = target_task };
    }

    fn deinit(self: *MacOSBackend, _: std.Io) void {
        _ = darwin.mach_port_deallocate(darwin.mach_task_self(), self.target_task);
    }

    fn read(self: *MacOSBackend, _: std.Io, addr: usize, buf: []u8) ProcessError!usize {
        // Keep reads bounded so inaccessible edges can still return partial progress.
        const max_chunk: usize = 64 * 1024;
        var nread: usize = 0;

        while (nread < buf.len) {
            const remaining = buf.len - nread;
            const read_size = @min(remaining, max_chunk);

            // mach_vm_read_overwrite copies bytes from the target_task address directly into our existing buffer.
            // Unlike mach_vm_read, it does not allocate a temporary buffer in our process that we then have to copy from and vm_deallocate.
            var out_size: darwin.mach_vm_size_t = 0;
            const kern_result = mach_vm_read_overwrite(
                self.target_task,
                addr + nread,
                read_size,
                @intFromPtr(buf[nread..].ptr),
                &out_size,
            );

            if (kern_result != 0) return if (nread == 0) ProcessError.ReadFailed else nread;
            if (out_size == 0) break;

            const read_count = @min(read_size, out_size);
            nread += read_count;
            if (read_count < read_size) break;
        }

        return nread;
    }

    fn write(self: *MacOSBackend, _: std.Io, addr: usize, data: []const u8) ProcessError!void {
        if (data.len == 0) return;

        // Might need mach_vm_protect to change region protections to write to un-writtable regions.
        // Usually we'd ignore those but programs (like PINCE) can scan non-writtable regions.
        // TODO: Decide if libmemscan should forcibly write to write-disabled regions.
        const kern_result = darwin.mach_vm_write(self.target_task, addr, @intFromPtr(data.ptr), @intCast(data.len));
        if (kern_result != 0) return ProcessError.WriteFailed;
    }

    fn readRegions(self: *MacOSBackend, io: std.Io, pid: std.posix.pid_t, allocator: std.mem.Allocator, level: ScanLevel) ProcessError![]Region {
        var regions: std.ArrayList(Region) = .empty;
        errdefer {
            for (regions.items) |*r| r.deinit(allocator);
            regions.deinit(allocator);
        }

        // Tracking Mach-O images
        const ImageLoad = struct {
            filename: []const u8,
            load_addr: usize,
            dev: i32,
            ino: std.c.ino_t,
            has_identity: bool,
        };

        const SM_COW: u8 = 1;
        const SM_PRIVATE: u8 = 2;
        const SM_SHARED: u8 = 4;
        const SM_TRUESHARED: u8 = 5;
        const SM_PRIVATE_ALIASED: u8 = 6;
        const SM_SHARED_ALIASED: u8 = 7;
        const KERN_INVALID_ADDRESS: darwin.kern_return_t = 1;

        const VM_MEMORY_MALLOC_FIRST: u32 = 1;
        const VM_MEMORY_MALLOC_LAST: u32 = 9;
        const VM_MEMORY_MALLOC_NANO: u32 = 11;
        const VM_MEMORY_MALLOC_PROB_GUARD: u32 = 13;
        const VM_MEMORY_STACK: u32 = 30;

        var image_loads: std.ArrayList(ImageLoad) = .empty;
        defer {
            for (image_loads.items) |load| allocator.free(load.filename);
            image_loads.deinit(allocator);
        }

        // Grab executable name for specified PID.
        var exe_name_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
        var exe_name: []const u8 = "";
        var exe_stat: std.c.Stat = undefined;
        var exe_has_identity = false;
        const exe_name_raw_len = proc_pidpath(pid, &exe_name_buf, exe_name_buf.len);
        if (exe_name_raw_len > 0) {
            const exe_name_len: usize = @intCast(@min(exe_name_raw_len, exe_name_buf.len));
            const exe_name_path = exe_name_buf[0..exe_name_len];
            exe_name = exe_name_path[0 .. std.mem.findScalar(u8, exe_name_path, 0) orelse exe_name_path.len];
            if (exe_name.len < exe_name_buf.len) {
                exe_name_buf[exe_name.len] = 0;
                exe_has_identity = std.c.fstatat(std.c.AT.FDCWD, @ptrCast(exe_name_buf[0..].ptr), &exe_stat, 0) == 0;
            }
        }

        // Note that address is an in/out variable. When calling mach_vm_region*, we supply it an address of where to begin searching
        // where upon return, it's populated with the address of a found region.
        var address: darwin.mach_vm_address_t = 0;
        var depth: darwin.natural_t = 0;
        var region_id: u32 = 0;
        var filename_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;

        while (true) {
            var region_size: darwin.mach_vm_size_t = 0;
            var info: darwin.vm_region_submap_info_64 = undefined;
            var info_count: darwin.mach_msg_type_number_t = darwin.VM.REGION.SUBMAP_INFO_COUNT_64;

            const kern_result = darwin.mach_vm_region_recurse(self.target_task, &address, &region_size, &depth, @ptrCast(&info), &info_count);
            if (kern_result == KERN_INVALID_ADDRESS) break;
            if (kern_result != 0) return ProcessError.RegionEnumFailed;
            if (region_size == 0) break;

            if (info.is_submap != 0) {
                depth += 1;
                continue;
            }

            const next_address = std.math.add(darwin.mach_vm_address_t, address, region_size) catch break;
            defer address = next_address;

            const region_flags = RegionFlags{
                .read = info.protection.READ,
                .write = info.protection.WRITE,
                .exec = info.protection.EXEC,
                .shared = info.share_mode == SM_SHARED or
                    info.share_mode == SM_TRUESHARED or
                    info.share_mode == SM_SHARED_ALIASED,
                .private = info.share_mode == SM_PRIVATE or
                    info.share_mode == SM_PRIVATE_ALIASED or
                    info.share_mode == SM_COW,
            };

            if (!region_flags.read) continue;

            // Grab the filename that backs up this region
            // If empty (""), might be anonymous region which is the equivalent of Linux BSS.
            var filename: []const u8 = "";
            const filename_raw_len = proc_regionfilename(pid, address, &filename_buf, filename_buf.len);
            if (filename_raw_len > 0) {
                const filename_len: usize = @intCast(@min(filename_raw_len, filename_buf.len));
                const filename_path = filename_buf[0..filename_len];
                filename = filename_path[0 .. std.mem.findScalar(u8, filename_path, 0) orelse filename_path.len];
            }

            // If region has a filename, let's grab the fstat so we can also compare using dev and ino
            // instead of just comparing path strings.
            var filename_stat: std.c.Stat = undefined;
            const filename_has_identity = filename.len > 0 and filename.len < filename_buf.len and blk: {
                filename_buf[filename.len] = 0;
                break :blk std.c.fstatat(std.c.AT.FDCWD, @ptrCast(filename_buf[0..].ptr), &filename_stat, 0) == 0;
            };

            // Main executable region if same device and inode as the filename of the PID.
            // Fallback to filename path equality checking.
            const main_executable_region = filename.len > 0 and
                ((exe_has_identity and filename_has_identity and exe_stat.dev == filename_stat.dev and exe_stat.ino == filename_stat.ino) or
                    (exe_name.len > 0 and std.mem.eql(u8, filename, exe_name)));

            var load_addr = address; // Initialize load address with the region start address as fallback.
            if (filename.len > 0 and (region_flags.exec or main_executable_region)) {
                var found_load_addr = false;

                // Do we already have a cached image load addr for this filename?
                // Same method as .EXE checking, use dev and ino before falling back to str equality.
                for (image_loads.items) |load| {
                    const same_image = if (load.has_identity and filename_has_identity)
                        load.dev == filename_stat.dev and load.ino == filename_stat.ino
                    else
                        std.mem.eql(u8, load.filename, filename);

                    if (same_image) {
                        load_addr = load.load_addr;
                        found_load_addr = true;
                        break;
                    }
                }

                // We didn't have a cached load addr, so we'll have to manually check and cache if found
                if (!found_load_addr and region_flags.exec and region_size >= @sizeOf(u32)) {
                    // If this is an executable region, read the first 4 bytes of this region and check for Mach-O magic.
                    var magic_buf: [@sizeOf(u32)]u8 = undefined;
                    if ((self.read(io, address, magic_buf[0..]) catch 0) == magic_buf.len) {
                        const magic = std.mem.readInt(u32, &magic_buf, .native);

                        // If we indeed classified this file as Mach-O using the magic at the start of region, cache this image load for other regions' checks.
                        if (magic == std.macho.MH_MAGIC or magic == std.macho.MH_MAGIC_64) {
                            load_addr = address;

                            const image_filename = allocator.dupe(u8, filename) catch return ProcessError.RegionEnumFailed;
                            image_loads.append(allocator, .{
                                .filename = image_filename,
                                .load_addr = address,
                                .dev = if (filename_has_identity) filename_stat.dev else 0,
                                .ino = if (filename_has_identity) filename_stat.ino else 0,
                                .has_identity = filename_has_identity,
                            }) catch {
                                allocator.free(image_filename);
                                return ProcessError.RegionEnumFailed;
                            };
                        }
                    }
                }
            }

            const kind: RegionKind = blk: {
                if (info.user_tag == VM_MEMORY_STACK) break :blk .STACK;
                if (main_executable_region) break :blk .EXE;
                if (region_flags.exec) break :blk .CODE;
                if (filename.len == 0 and ((info.user_tag >= VM_MEMORY_MALLOC_FIRST and info.user_tag <= VM_MEMORY_MALLOC_LAST) or
                    (info.user_tag >= VM_MEMORY_MALLOC_NANO and info.user_tag <= VM_MEMORY_MALLOC_PROB_GUARD)))
                {
                    break :blk .HEAP;
                }

                break :blk .MISC;
            };

            // We do two calls to isUsefulRegion because main_executable_region can be based on dev+ino checks
            // instead of the filename == exe_name checks like Linux is doing, so we have to double check with
            // a explicit filename == filename in case the first one returns a false positive.
            if (!isUsefulRegion(kind, region_flags, filename, exe_name, level) and
                !(main_executable_region and isUsefulRegion(kind, region_flags, filename, filename, level)))
            {
                continue;
            }

            const filename_copy = allocator.dupe(u8, filename) catch return ProcessError.RegionEnumFailed;
            regions.append(allocator, .{
                .start = address,
                .size = region_size,
                .kind = kind,
                .flags = region_flags,
                .load_addr = load_addr,
                .id = region_id,
                .filename = filename_copy,
            }) catch {
                allocator.free(filename_copy);
                return ProcessError.RegionEnumFailed;
            };

            region_id += 1;
        }

        return regions.toOwnedSlice(allocator) catch return ProcessError.RegionEnumFailed;
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "[Linux] parseMapsLine: normal executable region" {
    const line = "7f1234560000-7f1234561000 r-xp 00003000 08:01 99999 /usr/lib/libc.so.6";
    const result = parseMapsLine(line).?;
    try std.testing.expectEqual(0x7f1234560000, result.start);
    try std.testing.expectEqual(0x7f1234561000, result.end);
    try std.testing.expectEqual(0x3000, result.offset);
    try std.testing.expect(result.flags.read);
    try std.testing.expect(!result.flags.write);
    try std.testing.expect(result.flags.exec);
    try std.testing.expect(result.flags.private);
    try std.testing.expectEqualStrings("/usr/lib/libc.so.6", result.pathname);
}

test "[Linux] parseMapsLine: anonymous rw region (heap-like)" {
    const line = "55a000000000-55a000010000 rw-p 00000000 00:00 0 ";
    const result = parseMapsLine(line).?;
    try std.testing.expect(result.flags.read);
    try std.testing.expect(result.flags.write);
    try std.testing.expect(!result.flags.exec);
    try std.testing.expectEqualStrings("", result.pathname);
}

test "[Linux] parseMapsLine: [heap] region" {
    const line = "55b000000000-55b000100000 rw-p 00000000 00:00 0            [heap]";
    const result = parseMapsLine(line).?;
    try std.testing.expectEqualStrings("[heap]", result.pathname);
}

test "[Linux] parseMapsLine: malformed line returns null" {
    try std.testing.expectEqual(null, parseMapsLine("not a maps line"));
}

test "isUsefulRegion: heap is included in heap_stack_exe" {
    try std.testing.expect(isUsefulRegion(
        .HEAP,
        .{ .read = true, .write = true, .exec = false, .shared = false, .private = true },
        "[heap]",
        "/bin/myapp",
        .HEAP_STACK_EXE,
    ));
}

test "isUsefulRegion: read-only code region excluded from all_rw" {
    try std.testing.expect(!isUsefulRegion(
        .CODE,
        .{ .read = true, .write = false, .exec = true, .shared = false, .private = true },
        "/lib/libfoo.so",
        "/bin/myapp",
        .ALL_RW,
    ));
}

test "isUsefulRegion: anonymous writable region is included in heap_stack_exe_bss" {
    try std.testing.expect(isUsefulRegion(
        .MISC,
        .{ .read = true, .write = true, .exec = false, .shared = false, .private = true },
        "",
        "/bin/myapp",
        .HEAP_STACK_EXE_BSS,
    ));
}

test "isUsefulRegion: anonymous writable region is excluded from heap_stack_exe" {
    try std.testing.expect(!isUsefulRegion(
        .MISC,
        .{ .read = true, .write = true, .exec = false, .shared = false, .private = true },
        "",
        "/bin/myapp",
        .HEAP_STACK_EXE,
    ));
}

test "isUsefulRegion: shared library code is excluded from heap_stack_exe" {
    try std.testing.expect(!isUsefulRegion(
        .CODE,
        .{ .read = true, .write = true, .exec = true, .shared = true, .private = false },
        "/lib/libfoo.so",
        "/bin/myapp",
        .HEAP_STACK_EXE,
    ));
}

test "isUsefulRegion: writable executable mapping of main binary is included in heap_stack_exe" {
    try std.testing.expect(isUsefulRegion(
        .EXE,
        .{ .read = true, .write = true, .exec = true, .shared = false, .private = true },
        "/bin/myapp",
        "/bin/myapp",
        .HEAP_STACK_EXE,
    ));
}

test "isUsefulRegion: read-only exe region excluded from heap_stack_exe_bss" {
    try std.testing.expect(!isUsefulRegion(
        .EXE,
        .{ .read = true, .write = false, .exec = true, .shared = false, .private = true },
        "/bin/myapp",
        "/bin/myapp",
        .HEAP_STACK_EXE_BSS,
    ));
}

test "isUsefulRegion: read-only exe region excluded from heap_stack_exe" {
    try std.testing.expect(!isUsefulRegion(
        .EXE,
        .{ .read = true, .write = false, .exec = true, .shared = false, .private = true },
        "/bin/myapp",
        "/bin/myapp",
        .HEAP_STACK_EXE,
    ));
}

fn createTestPeFile(io: std.Io, path: []const u8, file_size: usize) !std.Io.File {
    var header: [0x1000]u8 = @splat(0);
    header[0] = 'M';
    header[1] = 'Z';
    std.mem.writeInt(u32, header[0x3C..0x40], 0x80, .little); // e_lfanew
    @memcpy(header[0x80..0x84], "PE\x00\x00");
    std.mem.writeInt(u16, header[0x86..0x88], 1, .little); // NumberOfSections
    std.mem.writeInt(u16, header[0x94..0x96], 0xF0, .little); // SizeOfOptionalHeader
    std.mem.writeInt(u16, header[0x98..0x9A], 0x20B, .little); // PE32+ magic
    std.mem.writeInt(u32, header[0xD0..0xD4], @intCast(3 * std.heap.pageSize()), .little); // SizeOfImage
    std.mem.writeInt(u32, header[0xD4..0xD8], 0x400, .little); // SizeOfHeaders
    std.mem.writeInt(u32, header[0x194..0x198], @intCast(2 * std.heap.pageSize()), .little); // section VirtualAddress
    std.mem.writeInt(u32, header[0x1AC..0x1B0], 0x80000000, .little); // IMAGE_SCN_MEM_WRITE

    const file = try std.Io.Dir.createFileAbsolute(io, path, .{ .read = true, .truncate = true });
    errdefer file.close(io);

    try file.writePositionalAll(io, header[0..@min(header.len, file_size)], 0);
    if (file_size > header.len) try file.writePositionalAll(io, &[_]u8{0}, file_size - 1);
    return file;
}

/// Maps "fd" like WINE maps a PE image: file-backed header page at offset 0, an anonymous rw slice and an inaccessible tail.
fn mapTestPeImage(fd: std.posix.fd_t, page_size: usize) ![]align(std.heap.page_size_min) u8 {
    const reservation = try std.posix.mmap(null, 3 * page_size, .{}, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    errdefer std.posix.munmap(reservation);

    const section_ptr: [*]align(std.heap.page_size_min) u8 = @ptrFromInt(@intFromPtr(reservation.ptr) + page_size);
    _ = try std.posix.mmap(reservation.ptr, page_size, .{ .READ = true }, .{ .TYPE = .PRIVATE, .FIXED = true }, fd, 0);
    _ = try std.posix.mmap(section_ptr, page_size, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED = true }, -1, 0);
    return reservation;
}

test "[Linux] readRegions: PE image spans claim WINE style anonymous slices" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;

    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const page_size = std.heap.pageSize();
    const pid = std.os.linux.getpid();

    var exe_path_buf: [64]u8 = undefined;
    const exe_path = try std.mem.print(&exe_path_buf, "/tmp/libmemscan-pe-test-{d}.exe", .{pid});
    const exe_file = try createTestPeFile(io, exe_path, page_size);
    defer exe_file.close(io);
    defer std.Io.Dir.deleteFileAbsolute(io, exe_path) catch {};

    var dll_path_buf: [64]u8 = undefined;
    const dll_path = try std.mem.print(&dll_path_buf, "/tmp/libmemscan-pe-test-{d}.dll", .{pid});
    const dll_file = try createTestPeFile(io, dll_path, page_size);
    defer dll_file.close(io);
    defer std.Io.Dir.deleteFileAbsolute(io, dll_path) catch {};

    const exe_mapping = try mapTestPeImage(exe_file.handle, page_size);
    defer std.posix.munmap(exe_mapping);
    const dll_mapping = try mapTestPeImage(dll_file.handle, page_size);
    defer std.posix.munmap(dll_mapping);
    const exe_base = @intFromPtr(exe_mapping.ptr);
    const dll_base = @intFromPtr(dll_mapping.ptr);

    var handle = ProcessHandle.attach(io, pid) catch |err| switch (err) {
        ProcessError.AttachFailed => return error.SkipZigTest,
        else => return err,
    };
    defer handle.deinit();

    const regions = try handle.readRegions(allocator, .ALL);
    defer {
        for (regions) |*region| region.deinit(allocator);
        allocator.free(regions);
    }

    var found: u32 = 0;
    for (regions) |region| {
        if (region.start == exe_base or region.start == exe_base + page_size) {
            // Anonymous exe slices adopt the image's filename, file-backed ones already have it.
            try std.testing.expectEqual(RegionKind.EXE, region.kind);
            try std.testing.expectEqual(exe_base, region.load_addr);
            try std.testing.expectEqualStrings(exe_path, region.filename);
        } else if (region.start == dll_base) {
            try std.testing.expectEqual(RegionKind.CODE, region.kind);
            try std.testing.expectEqual(dll_base, region.load_addr);
            try std.testing.expectEqualStrings(dll_path, region.filename);
        } else if (region.start == dll_base + page_size) {
            // Anonymous DLL slices stay unnamed to keep their BSS-like scan level inclusion.
            try std.testing.expectEqual(RegionKind.CODE, region.kind);
            try std.testing.expectEqual(dll_base, region.load_addr);
            try std.testing.expectEqualStrings("", region.filename);
        } else {
            continue;
        }
        found += 1;
    }
    try std.testing.expectEqual(4, found);
}

test "[Linux] readRegions: oversized PE mapping requires writable continuation" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;

    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const page_size = std.heap.pageSize();
    const pid = std.os.linux.getpid();

    var path_buf: [64]u8 = undefined;
    const path = try std.mem.print(&path_buf, "/tmp/libmemscan-pe-flat-{d}.exe", .{pid});
    const file = try createTestPeFile(io, path, 3 * page_size);
    defer file.close(io);
    defer std.Io.Dir.deleteFileAbsolute(io, path) catch {};

    const mapping = try std.posix.mmap(null, 2 * page_size, .{ .READ = true, .EXEC = true }, .{ .TYPE = .PRIVATE }, file.handle, 0);
    defer std.posix.munmap(mapping);
    const image = try std.posix.mmap(null, 3 * page_size, .{ .READ = true, .WRITE = true, .EXEC = true }, .{ .TYPE = .PRIVATE }, file.handle, 0);
    defer std.posix.munmap(image);
    _ = try std.posix.mmap(image.ptr, 2 * page_size, .{ .READ = true, .EXEC = true }, .{ .TYPE = .PRIVATE, .FIXED = true }, file.handle, 0);

    var handle = ProcessHandle.attach(io, pid) catch |err| switch (err) {
        ProcessError.AttachFailed => return error.SkipZigTest,
        else => return err,
    };
    defer handle.deinit();

    const regions = try handle.readRegions(allocator, .ALL);
    defer {
        for (regions) |*region| region.deinit(allocator);
        allocator.free(regions);
    }

    const image_base = @intFromPtr(image.ptr);
    var found: u2 = 0;
    for (regions) |region| {
        if (region.start == @intFromPtr(mapping.ptr)) {
            try std.testing.expectEqual(RegionKind.CODE, region.kind);
        } else if (region.start == image_base or region.start == image_base + 2 * page_size) {
            try std.testing.expectEqual(RegionKind.EXE, region.kind);
            try std.testing.expectEqual(image_base, region.load_addr);
            try std.testing.expectEqualStrings(path, region.filename);
        } else continue;
        found += 1;
    }
    try std.testing.expectEqual(3, found);
}

test "[Linux] readModules: images reach to the end of their anonymous parts" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;

    const io = std.testing.io;
    const page_size = std.heap.pageSize();
    const pid = std.os.linux.getpid();

    var dll_path_buf: [64]u8 = undefined;
    const dll_path = try std.mem.print(&dll_path_buf, "/tmp/libmemscan-module-test-{d}.dll", .{pid});
    const dll_file = try createTestPeFile(io, dll_path, page_size);
    defer dll_file.close(io);
    defer std.Io.Dir.deleteFileAbsolute(io, dll_path) catch {};
    const dll_mapping = try mapTestPeImage(dll_file.handle, page_size);
    defer std.posix.munmap(dll_mapping);

    var wine_dir_buf: [64]u8 = undefined;
    const wine_dir = try std.mem.print(&wine_dir_buf, "/tmp/libmemscan-module-test-{d}", .{pid});
    var wine_path_buf: [96]u8 = undefined;
    const wine_path = try std.mem.print(&wine_path_buf, "{s}/drive_c/windows/wine.dll", .{wine_dir});
    try std.Io.Dir.cwd().createDirPath(io, std.Io.Dir.path.dirname(wine_path).?);
    defer std.Io.Dir.cwd().deleteTree(io, wine_dir) catch {};
    const wine_file = try createTestPeFile(io, wine_path, page_size);
    defer wine_file.close(io);
    const wine_mapping = try mapTestPeImage(wine_file.handle, page_size);
    defer std.posix.munmap(wine_mapping);

    // Two pages of code, a page of .data and two pages of .bss behind it.
    var image = std.mem.zeroes(extern struct { header: std.elf.Elf64_Ehdr, segments: [2]std.elf.Elf64.Phdr });
    @memcpy(image.header.e_ident[0..7], "\x7fELF\x02\x01\x01");
    image.header.e_phoff = @sizeOf(std.elf.Elf64_Ehdr);
    image.header.e_phnum = 2;
    image.segments[0].type = .LOAD;
    image.segments[0].filesz = 2 * page_size;
    image.segments[0].memsz = 2 * page_size;
    image.segments[1].type = .LOAD;
    image.segments[1].flags.W = true;
    image.segments[1].offset = page_size;
    image.segments[1].vaddr = 2 * page_size;
    image.segments[1].filesz = page_size;
    image.segments[1].memsz = 3 * page_size - 1;

    var elf_path_buf: [64]u8 = undefined;
    const elf_path = try std.mem.print(&elf_path_buf, "/tmp/libmemscan-module-test-{d}.so", .{pid});
    const elf_file = try std.Io.Dir.createFileAbsolute(io, elf_path, .{ .read = true, .truncate = true });
    defer elf_file.close(io);
    defer std.Io.Dir.deleteFileAbsolute(io, elf_path) catch {};
    try elf_file.writePositionalAll(io, std.mem.asBytes(&image), 0);
    try elf_file.writePositionalAll(io, &.{0}, 3 * page_size - 1);

    // The image and behind it the whole file twice as plain data, which ends where the last segment would.
    const mapping = try std.posix.mmap(null, 11 * page_size, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    defer std.posix.munmap(mapping);
    for ([_][3]usize{ .{ 0, 2, 0 }, .{ 2, 1, 1 }, .{ 5, 3, 0 }, .{ 8, 3, 0 } }) |part| {
        _ = try std.posix.mmap(@alignCast(mapping.ptr + part[0] * page_size), part[1] * page_size, .{ .READ = true, .WRITE = part[2] != 0 }, .{ .TYPE = .PRIVATE, .FIXED = true }, elf_file.handle, part[2] * page_size);
    }

    var handle = ProcessHandle.attach(io, pid) catch |err| switch (err) {
        ProcessError.AttachFailed => return error.SkipZigTest,
        else => return err,
    };
    defer handle.deinit();

    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var found: u32 = 0;
    for (try handle.readModules(arena.allocator())) |module| {
        try std.testing.expect(!std.mem.eql(u8, module.name, "wine.dll"));
        if (std.mem.eql(u8, module.name, std.Io.Dir.path.basename(dll_path))) {
            try std.testing.expectEqual(@intFromPtr(dll_mapping.ptr), module.base);
            try std.testing.expectEqual(3 * page_size, module.size);
            found += 1;
        } else if (std.mem.eql(u8, module.name, std.Io.Dir.path.basename(elf_path))) {
            try std.testing.expectEqual(@intFromPtr(mapping.ptr), module.base);
            try std.testing.expectEqual(5 * page_size, module.size);
            found += 1;
        }
    }
    try std.testing.expectEqual(2, found);
}
