//! The signet CLI: Poly1305 one-time MAC (RFC 8439) over a file or stdin. It uses
//! only the Zig standard library plus the foxtrot poly1305 module.
//!
//! Poly1305 is a ONE-TIME MAC: a key must authenticate exactly one message.
//! Reusing a key for a second message leaks the key and is a complete break. This
//! tool exposes the raw primitive; for general use prefer the foxtrot AEAD, which
//! derives a fresh one-time key per message.

const std = @import("std");
const foxtrot = @import("foxtrot");

// POSIX mlock/munlock (libc), used best-effort to keep the decoded key buffer out
// of swap. The foxtrot library module stays libc-free; only this CLI links libc.
extern "c" fn mlock(addr: *const anyopaque, len: usize) c_int;
extern "c" fn munlock(addr: *const anyopaque, len: usize) c_int;

const version = "0.1.0";
const tag_size = 16;

const usage =
    \\signet - Poly1305 one-time MAC (RFC 8439)
    \\
    \\An educational implementation that has not been audited: do not use it to
    \\protect real data.
    \\
    \\USAGE:
    \\    signet --key <hex> [--in <path>] [--verify <hex>]
    \\
    \\Computes the 16-byte Poly1305 tag of a message under a 32-byte ONE-TIME key.
    \\
    \\WARNING: Poly1305 is a ONE-TIME MAC. A key must authenticate exactly one
    \\message; reusing a key for a second message leaks the key and is a complete
    \\break. If that is not exactly what you want, use the foxtrot AEAD instead, which
    \\derives a fresh one-time key per message for you.
    \\
    \\OPTIONS:
    \\    --key <hex>      32-byte one-time key, hex-encoded (64 hex chars) [required]
    \\    --in <path>      message file                                    [default: stdin]
    \\    --verify <hex>   expected tag (32 hex chars); compares in constant time and
    \\                     exits 0 on match, 1 on mismatch (prints nothing on stdout)
    \\    -h, --help       print this help and exit
    \\    --version        print the version and exit
    \\
    \\With no --verify, prints the tag as lowercase hex.
    \\
;

fn fail(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("signet: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

fn printOut(io: std.Io, text: []const u8) void {
    var stdout = std.Io.File.stdout();
    var wbuf: [4096]u8 = undefined;
    var fw = stdout.writer(io, &wbuf);
    fw.interface.writeAll(text) catch {};
    fw.interface.flush() catch {};
}

fn unhex(a: std.mem.Allocator, s: []const u8) ![]u8 {
    var clean: std.ArrayList(u8) = .empty;
    defer clean.deinit(a);
    for (s) |ch| {
        if (ch == ' ' or ch == '\t' or ch == '\n' or ch == '\r') continue;
        try clean.append(a, ch);
    }
    if (clean.items.len % 2 != 0) return error.OddHexLength;
    const out = try a.alloc(u8, clean.items.len / 2);
    errdefer a.free(out);
    _ = try std.fmt.hexToBytes(out, clean.items);
    return out;
}

fn readInput(a: std.mem.Allocator, io: std.Io, path: ?[]const u8) []u8 {
    if (path) |p| {
        const f = std.Io.Dir.cwd().openFile(io, p, .{}) catch fail("reading {s}: cannot open", .{p});
        defer f.close(io);
        var rbuf: [64 * 1024]u8 = undefined;
        var fr = f.reader(io, &rbuf);
        return fr.interface.allocRemaining(a, .unlimited) catch fail("reading {s}", .{p});
    }
    var stdin = std.Io.File.stdin();
    var rbuf: [64 * 1024]u8 = undefined;
    var fr = stdin.reader(io, &rbuf);
    return fr.interface.allocRemaining(a, .unlimited) catch fail("reading stdin", .{});
}

pub fn main(init: std.process.Init) !void {
    const a = init.gpa;
    const io = init.io;

    var it = std.process.Args.Iterator.init(init.minimal.args);
    _ = it.next(); // argv[0]

    var args: std.ArrayList([]const u8) = .empty;
    defer args.deinit(a);
    while (it.next()) |arg| {
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            printOut(io, usage);
            std.process.exit(0);
        }
        if (std.mem.eql(u8, arg, "--version")) {
            printOut(io, "signet " ++ version ++ "\n");
            std.process.exit(0);
        }
        try args.append(a, arg);
    }

    var key_hex: ?[]const u8 = null;
    var in_path: ?[]const u8 = null;
    var verify_hex: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.items.len) : (i += 1) {
        const flag = args.items[i];
        const need = struct {
            fn val(list: *std.ArrayList([]const u8), idx: *usize, f: []const u8) []const u8 {
                if (idx.* + 1 >= list.items.len) fail("{s} needs a value", .{f});
                idx.* += 1;
                return list.items[idx.*];
            }
        }.val;
        if (std.mem.eql(u8, flag, "--key")) {
            key_hex = need(&args, &i, flag);
        } else if (std.mem.eql(u8, flag, "--in")) {
            in_path = need(&args, &i, flag);
        } else if (std.mem.eql(u8, flag, "--verify")) {
            verify_hex = need(&args, &i, flag);
        } else {
            fail("unknown option \"{s}\"", .{flag});
        }
    }

    if (key_hex == null) fail("--key is required", .{});
    const key_bytes = unhex(a, key_hex.?) catch fail("key: invalid hex", .{});
    // Wipe the intermediate decoded-hex bytes too, not just the [32]u8 copy.
    defer {
        std.crypto.secureZero(u8, key_bytes);
        a.free(key_bytes);
    }
    if (key_bytes.len != 32) fail("key must be 32 bytes, got {d}", .{key_bytes.len});
    var key: [32]u8 = undefined;
    // Best-effort: lock the key out of swap, and wipe + unlock on exit. mlock may
    // fail (permissions, RLIMIT_MEMLOCK); ignore the result, the wipe still runs.
    _ = mlock(&key, key.len);
    defer {
        std.crypto.secureZero(u8, &key);
        _ = munlock(&key, key.len);
    }
    @memcpy(key[0..32], key_bytes);

    const message = readInput(a, io, in_path);
    defer a.free(message);

    const tag = foxtrot.poly1305.mac(&key, message);

    if (verify_hex) |vh| {
        const expected = unhex(a, vh) catch fail("verify: invalid hex", .{});
        defer a.free(expected);
        if (expected.len != tag_size) fail("expected tag must be {d} bytes, got {d}", .{ tag_size, expected.len });
        if (std.crypto.timing_safe.eql([16]u8, tag, expected[0..16].*)) {
            std.process.exit(0);
        }
        std.process.exit(1);
    }

    var hex_buf: [32]u8 = undefined;
    const hex = std.fmt.bytesToHex(tag, .lower);
    @memcpy(hex_buf[0..32], hex[0..32]);
    printOut(io, hex_buf[0..]);
    printOut(io, "\n");
}
