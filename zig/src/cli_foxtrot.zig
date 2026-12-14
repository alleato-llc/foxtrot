//! The foxtrot CLI: ChaCha-Poly1305 authenticated encryption over files or stdio,
//! using the FXS1 chunked streaming format. It supports the ChaCha8/12/20-Poly1305
//! and XChaCha20-Poly1305 variants via --variant, using only the Zig standard
//! library plus the foxtrot library.
//!
//! The on-disk layout is FXS1 (a 9-byte header then authenticated chunks); see the
//! foxtrot `stream` module. Both directions run in constant memory and work on
//! pipes: `encrypt` writes the header then each chunk's `ct || tag` as it is sealed,
//! and `decrypt` verifies each chunk before releasing its plaintext. The Rust, Go,
//! and TypeScript foxtrot CLIs use the identical format and variants, so their
//! outputs decrypt across all ports.

const std = @import("std");
const foxtrot = @import("foxtrot");
const stream = foxtrot.stream;
const secretstream = foxtrot.secretstream;

// POSIX mlock/munlock (libc), used best-effort to keep the decoded key buffer out
// of swap. The foxtrot library module stays libc-free; only this CLI links libc.
extern "c" fn mlock(addr: *const anyopaque, len: usize) c_int;
extern "c" fn munlock(addr: *const anyopaque, len: usize) c_int;

const version = "0.1.0";

const chunk_size: usize = stream.chunk_size;
const seg_len: usize = chunk_size + foxtrot.tag_size;

const usage =
    \\foxtrot - ChaCha-Poly1305 authenticated encryption (FXS1 streaming format)
    \\
    \\An educational implementation that has not been audited: do not use it to
    \\protect real data.
    \\
    \\USAGE:
    \\    foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]
    \\
    \\ARGS:
    \\    encrypt    input is plaintext; output is an FXS1 stream (header + authenticated chunks)
    \\    decrypt    input is an FXS1 stream; output is the recovered plaintext
    \\
    \\OPTIONS:
    \\    --key <hex>       32-byte key, hex-encoded (64 hex chars)         [required]
    \\    --nonce <hex>     nonce, hex-encoded; 12 bytes (24 hex chars), or
    \\                      24 bytes (48 hex chars) for xchacha20           [required]
    \\    --variant <name>  chacha8 | chacha12 | chacha20 | xchacha20       [default: chacha20]
    \\    --aad <hex>       associated data, hex-encoded                    [default: empty]
    \\    --format <name>   fxs1 (default) | secretstream                   [default: fxs1]
    \\    --chunk-size <n>  secretstream message size, bytes (decrypt only) [default: 4096]
    \\    --in <path>       input file                                      [default: stdin]
    \\    --out <path>      output file                                     [default: stdout]
    \\    -h, --help        print this help and exit
    \\    --version         print the version and exit
    \\
    \\INTEROP:
    \\    --format secretstream  decrypt a libsodium crypto_secretstream file (decrypt
    \\                           only; needs --key and the --chunk-size used to encrypt;
    \\                           --nonce/--variant/--aad do not apply).
    \\
    \\VARIANTS:
    \\    chacha20    the standard ChaCha20-Poly1305 (RFC 8439)
    \\    xchacha20   24-byte nonce (safe to pick at random); standard, draft-verified
    \\    chacha12    reduced-round speed variant; nonstandard, no official vectors
    \\    chacha8     reduced-round speed variant; nonstandard, no official vectors
    \\
    \\The output is the FXS1 chunked streaming format: a 9-byte header followed by
    \\64 KiB plaintext chunks, each authenticated. Large files encrypt and decrypt in
    \\constant memory, on pipes, with each chunk verified before its plaintext is
    \\released. A key and nonce must never be reused together for two different messages.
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

fn parseVariant(name: []const u8) foxtrot.Variant {
    if (name.len == 0 or std.mem.eql(u8, name, "chacha20")) return .chacha20;
    if (std.mem.eql(u8, name, "chacha8")) return .chacha8;
    if (std.mem.eql(u8, name, "chacha12")) return .chacha12;
    if (std.mem.eql(u8, name, "xchacha20")) return .xchacha20;
    fail("unknown variant \"{s}\" (chacha8|chacha12|chacha20|xchacha20)", .{name});
}

/// Read exactly buf.len bytes, or fewer at EOF; return the number filled. Wraps the
/// reader's short-read primitive so a full chunk is assembled even when the OS hands
/// back partial reads (common on pipes).
fn readFill(r: *std.Io.Reader, buf: []u8) usize {
    return r.readSliceShort(buf) catch fail("reading input", .{});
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
    var format_name: []const u8 = "fxs1";
    var chunk_str: ?[]const u8 = null;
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
        } else if (std.mem.eql(u8, flag, "--format")) {
            format_name = need(&args, &i, flag);
        } else if (std.mem.eql(u8, flag, "--chunk-size")) {
            chunk_str = need(&args, &i, flag);
        } else if (std.mem.eql(u8, flag, "--in")) {
            in_path = need(&args, &i, flag);
        } else if (std.mem.eql(u8, flag, "--out")) {
            out_path = need(&args, &i, flag);
        } else {
            fail("unknown option \"{s}\"", .{flag});
        }
    }

    // Resolve the output format. secretstream is libsodium interop, decrypt-only.
    const secretstream_mode = std.mem.eql(u8, format_name, "secretstream");
    if (!secretstream_mode and !std.mem.eql(u8, format_name, "fxs1")) {
        fail("unknown --format \"{s}\" (fxs1|secretstream)", .{format_name});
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

    // The libsodium secretstream interop path: decrypt only, key + chunk size, no
    // nonce/variant/aad. (See the foxtrot `secretstream` module.)
    if (secretstream_mode) {
        if (encrypting) {
            fail("--format secretstream is decrypt-only (foxtrot does not produce secretstream files)", .{});
        }
        const chunk: usize = if (chunk_str) |s|
            (std.fmt.parseInt(usize, s, 10) catch fail("--chunk-size must be a positive integer", .{}))
        else
            4096;
        if (chunk == 0) fail("--chunk-size must be a positive integer", .{});
        doDecryptSecretstream(a, io, &key, chunk, in_path, out_path);
        return;
    }

    const variant = parseVariant(variant_name);
    if (nonce_hex == null) fail("--nonce is required", .{});

    const nonce = unhex(a, nonce_hex.?) catch fail("nonce: invalid hex", .{});
    defer a.free(nonce);

    var aad: []const u8 = &.{};
    var aad_owned: ?[]u8 = null;
    if (aad_hex) |h| {
        aad_owned = unhex(a, h) catch fail("aad: invalid hex", .{});
        aad = aad_owned.?;
    }
    defer if (aad_owned) |x| a.free(x);

    if (encrypting) {
        doEncrypt(a, io, variant, &key, nonce, aad, in_path, out_path);
    } else {
        doDecrypt(a, io, variant, &key, nonce, aad, in_path, out_path);
    }
}

/// Encrypt: write the header, read chunk_size plaintext at a time, seal each chunk,
/// and write `ct || tag` as it comes. Constant memory, works on pipes and files.
fn doEncrypt(
    a: std.mem.Allocator,
    io: std.Io,
    variant: foxtrot.Variant,
    key: *const [32]u8,
    nonce: []const u8,
    aad: []const u8,
    in_path: ?[]const u8,
    out_path: ?[]const u8,
) void {
    const enc_init = stream.StreamEncryptor.init(a, variant, key, nonce, aad) catch |e| handleErr(e, variant);
    var enc = enc_init.encryptor;
    defer enc.deinit();
    const header = enc_init.header;

    // Input reader.
    var in_file: ?std.Io.File = null;
    defer if (in_file) |f| f.close(io);
    var rbuf: [64 * 1024]u8 = undefined;
    var reader: *std.Io.Reader = undefined;
    var fr_storage: std.Io.File.Reader = undefined;
    if (in_path) |p| {
        const f = std.Io.Dir.cwd().openFile(io, p, .{}) catch fail("reading {s}: cannot open", .{p});
        in_file = f;
        fr_storage = f.reader(io, &rbuf);
        reader = &fr_storage.interface;
    } else {
        const f = std.Io.File.stdin();
        fr_storage = f.reader(io, &rbuf);
        reader = &fr_storage.interface;
    }

    // Output writer.
    var out_file: ?std.Io.File = null;
    defer if (out_file) |f| f.close(io);
    var wbuf: [64 * 1024]u8 = undefined;
    var writer: *std.Io.Writer = undefined;
    var fw_storage: std.Io.File.Writer = undefined;
    if (out_path) |p| {
        const f = std.Io.Dir.cwd().createFile(io, p, .{}) catch fail("writing {s}: cannot create", .{p});
        out_file = f;
        fw_storage = f.writer(io, &wbuf);
        writer = &fw_storage.interface;
    } else {
        const f = std.Io.File.stdout();
        fw_storage = f.writer(io, &wbuf);
        writer = &fw_storage.interface;
    }

    writer.writeAll(&header) catch fail("writing output", .{});

    // Read one chunk's worth at a time; feed the encryptor and flush whatever full
    // non-last chunks it emits. The encryptor holds the trailing bytes back so the
    // final chunk is sealed by finalize().
    var buf = a.alloc(u8, chunk_size) catch fail("out of memory", .{});
    defer a.free(buf);
    while (true) {
        const n = readFill(reader, buf);
        if (n == 0) break;
        const out = enc.update(buf[0..n]) catch fail("out of memory", .{});
        defer a.free(out);
        if (out.len > 0) writer.writeAll(out) catch fail("writing output", .{});
        if (n < buf.len) break;
    }
    const last = enc.finalize() catch fail("out of memory", .{});
    defer a.free(last);
    writer.writeAll(last) catch fail("writing output", .{});
    writer.flush() catch fail("writing output", .{});
}

/// Decrypt: read the 9-byte header, build the decryptor, then read segments of
/// seg_len bytes with one-segment look-ahead to mark the last. Verify each chunk
/// before writing it. On auth failure, delete any --out file and exit 1. Constant
/// memory, works on pipes both ways.
fn doDecrypt(
    a: std.mem.Allocator,
    io: std.Io,
    variant: foxtrot.Variant,
    key: *const [32]u8,
    nonce: []const u8,
    aad: []const u8,
    in_path: ?[]const u8,
    out_path: ?[]const u8,
) void {
    // Input reader.
    var in_file: ?std.Io.File = null;
    defer if (in_file) |f| f.close(io);
    var rbuf: [64 * 1024]u8 = undefined;
    var reader: *std.Io.Reader = undefined;
    var fr_storage: std.Io.File.Reader = undefined;
    if (in_path) |p| {
        const f = std.Io.Dir.cwd().openFile(io, p, .{}) catch fail("reading {s}: cannot open", .{p});
        in_file = f;
        fr_storage = f.reader(io, &rbuf);
        reader = &fr_storage.interface;
    } else {
        const f = std.Io.File.stdin();
        fr_storage = f.reader(io, &rbuf);
        reader = &fr_storage.interface;
    }

    var header: [stream.header_len]u8 = undefined;
    const got = readFill(reader, &header);
    if (got < stream.header_len) fail("input is too short to contain an FXS1 header", .{});
    // Validate the header up front for a clear error before touching the output.
    _ = stream.decodeHeader(&header) catch |e| handleErr(e, variant);

    var dec = stream.StreamDecryptor.init(a, variant, key, nonce, &header, aad) catch |e| handleErr(e, variant);
    defer dec.deinit();

    // Output writer.
    var out_file: ?std.Io.File = null;
    var wbuf: [64 * 1024]u8 = undefined;
    var fw_storage: std.Io.File.Writer = undefined;
    var writer: *std.Io.Writer = undefined;
    if (out_path) |p| {
        const f = std.Io.Dir.cwd().createFile(io, p, .{}) catch fail("writing {s}: cannot create", .{p});
        out_file = f;
        fw_storage = f.writer(io, &wbuf);
        writer = &fw_storage.interface;
    } else {
        const f = std.Io.File.stdout();
        fw_storage = f.writer(io, &wbuf);
        writer = &fw_storage.interface;
    }

    // Helper to delete a partial --out file then exit 1 on auth failure.
    const authFail = struct {
        fn run(of: *?std.Io.File, op: ?[]const u8, the_io: std.Io) noreturn {
            if (of.*) |f| {
                f.close(the_io);
                of.* = null;
            }
            if (op) |p| std.Io.Dir.cwd().deleteFile(the_io, p) catch {};
            std.debug.print("foxtrot: authentication failed\n", .{});
            std.process.exit(1);
        }
    }.run;

    // One-segment look-ahead: hold a segment until we know whether more bytes follow.
    // A segment is the last iff the read after it yields nothing.
    var current = a.alloc(u8, seg_len) catch fail("out of memory", .{});
    defer a.free(current);
    var next = a.alloc(u8, seg_len) catch fail("out of memory", .{});
    defer a.free(next);

    var cur_len = readFill(reader, current);
    while (true) {
        const next_len = readFill(reader, next);
        const is_last = next_len == 0;

        const pt = dec.decryptChunk(current[0..cur_len], is_last) catch {
            // Verify-before-emit failed: nothing further is written.
            writer.flush() catch {};
            authFail(&out_file, out_path, io);
        };
        defer a.free(pt);
        writer.writeAll(pt) catch fail("writing output", .{});

        if (is_last) break;
        // Swap current and next so the look-ahead becomes the new current.
        const tmp = current;
        current = next;
        next = tmp;
        cur_len = next_len;
    }

    writer.flush() catch fail("writing output", .{});
    if (out_file) |f| f.close(io);
}

/// Decrypt a libsodium secretstream file (interop). Read the 24-byte header, then
/// read fixed `chunk + A_LEN` byte messages, verify-and-decrypt each, and stop at
/// the FINAL tag. The chunk size must match the encrypter; a wrong size misaligns
/// the first message and fails its authentication. On auth failure, delete any
/// --out file and exit 1. The stream is truncated if it ends before a FINAL message.
fn doDecryptSecretstream(
    a: std.mem.Allocator,
    io: std.Io,
    key: *const [32]u8,
    chunk: usize,
    in_path: ?[]const u8,
    out_path: ?[]const u8,
) void {
    // Input reader.
    var in_file: ?std.Io.File = null;
    defer if (in_file) |f| f.close(io);
    var rbuf: [64 * 1024]u8 = undefined;
    var reader: *std.Io.Reader = undefined;
    var fr_storage: std.Io.File.Reader = undefined;
    if (in_path) |p| {
        const f = std.Io.Dir.cwd().openFile(io, p, .{}) catch fail("reading {s}: cannot open", .{p});
        in_file = f;
        fr_storage = f.reader(io, &rbuf);
        reader = &fr_storage.interface;
    } else {
        const f = std.Io.File.stdin();
        fr_storage = f.reader(io, &rbuf);
        reader = &fr_storage.interface;
    }

    var header: [secretstream.HEADER_LEN]u8 = undefined;
    const got = readFill(reader, &header);
    if (got < secretstream.HEADER_LEN) fail("input is too short to contain a secretstream header", .{});

    var pull = secretstream.Pull.init(key, &header) catch fail("input is not a valid secretstream", .{});
    defer pull.deinit();

    // Output writer.
    var out_file: ?std.Io.File = null;
    var wbuf: [64 * 1024]u8 = undefined;
    var fw_storage: std.Io.File.Writer = undefined;
    var writer: *std.Io.Writer = undefined;
    if (out_path) |p| {
        const f = std.Io.Dir.cwd().createFile(io, p, .{}) catch fail("writing {s}: cannot create", .{p});
        out_file = f;
        fw_storage = f.writer(io, &wbuf);
        writer = &fw_storage.interface;
    } else {
        const f = std.Io.File.stdout();
        fw_storage = f.writer(io, &wbuf);
        writer = &fw_storage.interface;
    }

    // Helper to delete a partial --out file then exit 1 with a message.
    const stop = struct {
        fn run(of: *?std.Io.File, op: ?[]const u8, the_io: std.Io, w: *std.Io.Writer, msg: []const u8) noreturn {
            w.flush() catch {};
            if (of.*) |f| {
                f.close(the_io);
                of.* = null;
            }
            if (op) |p| std.Io.Dir.cwd().deleteFile(the_io, p) catch {};
            std.debug.print("foxtrot: {s}\n", .{msg});
            std.process.exit(1);
        }
    }.run;

    const ss_seg_len = chunk + secretstream.A_LEN;
    var buf = a.alloc(u8, ss_seg_len) catch fail("out of memory", .{});
    defer a.free(buf);

    while (true) {
        const n = readFill(reader, buf);
        if (n == 0) {
            // Ran out of input before a FINAL message: truncated stream.
            stop(&out_file, out_path, io, writer, "secretstream is truncated (no final message)");
        }
        const msg = pull.pull(a, buf[0..n], &.{}) catch {
            stop(&out_file, out_path, io, writer, "authentication failed");
        };
        defer a.free(msg.plaintext);
        writer.writeAll(msg.plaintext) catch fail("writing output", .{});
        if (msg.tag == secretstream.TAG_FINAL) break;
    }

    writer.flush() catch fail("writing output", .{});
    if (out_file) |f| f.close(io);
}

fn handleErr(e: anyerror, variant: foxtrot.Variant) noreturn {
    switch (e) {
        stream.Error.BadNonceLength => {
            const n = variant.nonceLen();
            fail("--nonce must be {d} bytes ({d} hex chars) for this variant", .{ n, n * 2 });
        },
        stream.Error.AuthFailed => fail("authentication failed", .{}),
        stream.Error.MalformedStream => fail("input is not a valid FXS1 stream", .{}),
        foxtrot.Error.MessageTooLong => fail("a chunk is too long for one message", .{}),
        error.OutOfMemory => fail("out of memory", .{}),
        else => fail("{s}", .{@errorName(e)}),
    }
}
