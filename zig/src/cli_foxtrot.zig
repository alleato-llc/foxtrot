//! The foxtrot CLI: ChaCha-Poly1305 authenticated encryption over files or stdio.
//! It supports the ChaCha8/12/20-Poly1305 and XChaCha20-Poly1305 variants via
//! --variant, using only the Zig standard library plus the foxtrot library.
//!
//! The on-disk layout is the standard combined-AEAD framing: encrypt writes the
//! ciphertext followed by the 16-byte tag, and decrypt expects the same. The Rust,
//! Go, and TypeScript foxtrot CLIs use the identical layout and variants, so their
//! outputs decrypt across all ports.

const std = @import("std");
const foxtrot = @import("foxtrot");

// POSIX mlock/munlock (libc), used best-effort to keep the decoded key buffer out
// of swap. The foxtrot library module stays libc-free; only this CLI links libc.
extern "c" fn mlock(addr: *const anyopaque, len: usize) c_int;
extern "c" fn munlock(addr: *const anyopaque, len: usize) c_int;

const version = "0.1.0";

const usage =
    \\foxtrot - ChaCha-Poly1305 authenticated encryption (RFC 8439 + variants)
    \\
    \\USAGE:
    \\    foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]
    \\
    \\ARGS:
    \\    encrypt    input is plaintext; output is ciphertext followed by the 16-byte tag
    \\    decrypt    input is ciphertext followed by the 16-byte tag; output is plaintext
    \\
    \\OPTIONS:
    \\    --key <hex>       32-byte key, hex-encoded (64 hex chars)         [required]
    \\    --nonce <hex>     nonce, hex-encoded; 12 bytes (24 hex chars), or
    \\                      24 bytes (48 hex chars) for xchacha20           [required]
    \\    --variant <name>  chacha8 | chacha12 | chacha20 | xchacha20       [default: chacha20]
    \\    --aad <hex>       associated data, hex-encoded                    [default: empty]
    \\    --in <path>       input file                                      [default: stdin]
    \\    --out <path>      output file                                     [default: stdout]
    \\    -h, --help        print this help and exit
    \\    --version         print the version and exit
    \\
    \\VARIANTS:
    \\    chacha20    the standard ChaCha20-Poly1305 (RFC 8439)
    \\    xchacha20   24-byte nonce (safe to pick at random); standard, draft-verified
    \\    chacha12    reduced-round speed variant; nonstandard, no official vectors
    \\    chacha8     reduced-round speed variant; nonstandard, no official vectors
    \\
    \\A key and nonce must never be reused together for two different messages.
    \\
;

fn fail(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("foxtrot: " ++ fmt ++ "\n", args);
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
    // Strip ASCII whitespace, then hex-decode.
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

fn writeOutput(io: std.Io, path: ?[]const u8, data: []const u8) void {
    if (path) |p| {
        const f = std.Io.Dir.cwd().createFile(io, p, .{}) catch fail("writing {s}: cannot create", .{p});
        defer f.close(io);
        var wbuf: [64 * 1024]u8 = undefined;
        var fw = f.writer(io, &wbuf);
        fw.interface.writeAll(data) catch fail("writing {s}", .{p});
        fw.interface.flush() catch fail("writing {s}", .{p});
        return;
    }
    var stdout = std.Io.File.stdout();
    var wbuf: [64 * 1024]u8 = undefined;
    var fw = stdout.writer(io, &wbuf);
    fw.interface.writeAll(data) catch fail("writing stdout", .{});
    fw.interface.flush() catch fail("writing stdout", .{});
}

fn parseVariant(name: []const u8) foxtrot.Variant {
    if (name.len == 0 or std.mem.eql(u8, name, "chacha20")) return .chacha20;
    if (std.mem.eql(u8, name, "chacha8")) return .chacha8;
    if (std.mem.eql(u8, name, "chacha12")) return .chacha12;
    if (std.mem.eql(u8, name, "xchacha20")) return .xchacha20;
    fail("unknown variant \"{s}\" (chacha8|chacha12|chacha20|xchacha20)", .{name});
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
            printOut(io, "foxtrot " ++ version ++ "\n");
            std.process.exit(0);
        }
        try args.append(a, arg);
    }

    if (args.items.len == 0) fail("missing command (encrypt|decrypt); see --help", .{});
    const cmd = args.items[0];
    var encrypting: bool = undefined;
    if (std.mem.eql(u8, cmd, "encrypt")) {
        encrypting = true;
    } else if (std.mem.eql(u8, cmd, "decrypt")) {
        encrypting = false;
    } else {
        fail("unknown command \"{s}\" (encrypt|decrypt)", .{cmd});
    }

    var key_hex: ?[]const u8 = null;
    var nonce_hex: ?[]const u8 = null;
    var aad_hex: ?[]const u8 = null;
    var variant_name: []const u8 = "";
    var in_path: ?[]const u8 = null;
    var out_path: ?[]const u8 = null;

    var i: usize = 1;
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
        } else if (std.mem.eql(u8, flag, "--nonce")) {
            nonce_hex = need(&args, &i, flag);
        } else if (std.mem.eql(u8, flag, "--aad")) {
            aad_hex = need(&args, &i, flag);
        } else if (std.mem.eql(u8, flag, "--variant")) {
            variant_name = need(&args, &i, flag);
        } else if (std.mem.eql(u8, flag, "--in")) {
            in_path = need(&args, &i, flag);
        } else if (std.mem.eql(u8, flag, "--out")) {
            out_path = need(&args, &i, flag);
        } else {
            fail("unknown option \"{s}\"", .{flag});
        }
    }

    const variant = parseVariant(variant_name);

    if (key_hex == null) fail("--key is required", .{});
    if (nonce_hex == null) fail("--nonce is required", .{});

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

    const nonce = unhex(a, nonce_hex.?) catch fail("nonce: invalid hex", .{});
    defer a.free(nonce);

    var aad: []const u8 = &.{};
    var aad_owned: ?[]u8 = null;
    if (aad_hex) |h| {
        aad_owned = unhex(a, h) catch fail("aad: invalid hex", .{});
        aad = aad_owned.?;
    }
    defer if (aad_owned) |x| a.free(x);

    const input = readInput(a, io, in_path);
    defer a.free(input);

    if (encrypting) {
        const res = foxtrot.seal(a, variant, &key, nonce, aad, input) catch |e| handleErr(e, variant);
        defer a.free(res.ciphertext);
        const output = a.alloc(u8, res.ciphertext.len + foxtrot.tag_size) catch fail("out of memory", .{});
        defer a.free(output);
        @memcpy(output[0..res.ciphertext.len], res.ciphertext);
        @memcpy(output[res.ciphertext.len..], res.tag[0..]);
        writeOutput(io, out_path, output);
    } else {
        if (input.len < foxtrot.tag_size) fail("input is too short to contain a tag", .{});
        const ct = input[0 .. input.len - foxtrot.tag_size];
        const tag = input[input.len - foxtrot.tag_size ..];
        const pt = foxtrot.open(a, variant, &key, nonce, aad, ct, tag) catch |e| handleErr(e, variant);
        defer a.free(pt);
        writeOutput(io, out_path, pt);
    }
}

fn handleErr(e: anyerror, variant: foxtrot.Variant) noreturn {
    switch (e) {
        foxtrot.Error.BadNonceLength => {
            const n = variant.nonceLen();
            fail("--nonce must be {d} bytes ({d} hex chars) for this variant", .{ n, n * 2 });
        },
        foxtrot.Error.AuthFailed => fail("authentication failed", .{}),
        error.OutOfMemory => fail("out of memory", .{}),
        else => fail("{s}", .{@errorName(e)}),
    }
}
