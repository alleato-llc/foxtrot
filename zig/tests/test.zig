const std = @import("std");
const testing = std.testing;
const foxtrot = @import("foxtrot");
const chacha = foxtrot.chacha;
const poly1305 = foxtrot.poly1305;
const aead = foxtrot.chacha20poly1305;

// hex decodes a compile-time hex string into a fixed-size byte array.
fn hex(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

// hexAlloc decodes hex into a heap slice (for variable-length expected values).
fn hexAlloc(a: std.mem.Allocator, s: []const u8) ![]u8 {
    const out = try a.alloc(u8, s.len / 2);
    _ = try std.fmt.hexToBytes(out, s);
    return out;
}

// Case 1: ChaCha20 block, RFC 8439 section 2.3.2.
test "case 1: ChaCha20 block RFC 8439 2.3.2" {
    const key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const nonce = hex("000000090000004a00000000");
    const want = hex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e" ++
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e");
    const ks = chacha.block(&key, 1, &nonce, .r20);
    try testing.expectEqualSlices(u8, &want, &ks);
}

// Case 2: ChaCha20 encryption, RFC 8439 section 2.4.2, and decrypt round-trip.
test "case 2: ChaCha20 encryption RFC 8439 2.4.2 and round-trip" {
    const key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const nonce = hex("000000000000004a00000000");
    const pt = "Ladies and Gentlemen of the class of '99: " ++
        "If I could offer you only one tip for the future, sunscreen would be it.";
    const want = hex("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b" ++
        "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8" ++
        "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736" ++
        "5af90bbf74a35be6b40b8eedf2785e42874d");
    var buf: [pt.len]u8 = undefined;
    @memcpy(&buf, pt);
    chacha.apply(&key, 1, &nonce, .r20, &buf);
    try testing.expectEqualSlices(u8, &want, &buf);
    chacha.apply(&key, 1, &nonce, .r20, &buf);
    try testing.expectEqualSlices(u8, pt, &buf);
}

// Case 3: HChaCha20 subkey, draft-irtf-cfrg-xchacha-03 section 2.2.1.
test "case 3: HChaCha20 subkey draft xchacha-03 2.2.1" {
    const key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const nonce = hex("000000090000004a0000000031415927");
    const want = hex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");
    const subkey = chacha.hchacha20(&key, &nonce);
    try testing.expectEqualSlices(u8, &want, &subkey);
}

// Case 4: ChaCha8/12 block known-answer (from the Go test), a reduced-round
// round-trip, and that rounds 8/12/20 produce distinct keystream.
test "case 4: ChaCha8/12 known-answer, round-trip, distinctness" {
    const key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const nonce = hex("000000090000004a00000000");
    const want8 = hex("eead9dfbbc60443e9d6811bab8e60a3ac6001e0dfb985f65efcb0ea42454411c" ++
        "64747ef73d4766e0c20e19208e5cb11777d487263152e65dc5ff947fcab23b2b");
    const want12 = hex("7f8b136677c73799e3e7777d16e6d8ccc787ce39694990c628e087029ce9190b" ++
        "da4be31ac3fe2102a9ad737cf82fa3b06e68b63371c65c827299040ade1ba8a0");
    const ks8 = chacha.block(&key, 1, &nonce, .r8);
    try testing.expectEqualSlices(u8, &want8, &ks8);
    const ks12 = chacha.block(&key, 1, &nonce, .r12);
    try testing.expectEqualSlices(u8, &want12, &ks12);

    var k2: [32]u8 = .{0x11} ** 32;
    var n2: [12]u8 = .{0x22} ** 12;
    var original: [200]u8 = undefined;
    for (&original, 0..) |*b, i| b.* = @intCast(i & 0xff);
    for ([_]chacha.Rounds{ .r8, .r12, .r20 }) |rounds| {
        var buf = original;
        chacha.apply(&k2, 1, &n2, rounds, &buf);
        try testing.expect(!std.mem.eql(u8, &buf, &original));
        chacha.apply(&k2, 1, &n2, rounds, &buf);
        try testing.expectEqualSlices(u8, &original, &buf);
    }
    const b8 = chacha.block(&k2, 0, &n2, .r8);
    const b12 = chacha.block(&k2, 0, &n2, .r12);
    const b20 = chacha.block(&k2, 0, &n2, .r20);
    try testing.expect(!std.mem.eql(u8, &b8, &b12));
    try testing.expect(!std.mem.eql(u8, &b12, &b20));
    try testing.expect(!std.mem.eql(u8, &b8, &b20));
}

// Case 5: Poly1305 tag, RFC 8439 section 2.5.2.
test "case 5: Poly1305 tag RFC 8439 2.5.2" {
    const key = hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    const msg = "Cryptographic Forum Research Group";
    const want = hex("a8061dc1305136c6c22b8baf0c0127a9");
    const tag = poly1305.mac(&key, msg);
    try testing.expectEqualSlices(u8, &want, &tag);
}

// Case 6: Poly1305 incremental == one-shot across several chunk sizes.
test "case 6: Poly1305 incremental matches one-shot" {
    var key: [32]u8 = .{0x24} ** 32;
    var msg: [200]u8 = undefined;
    for (&msg, 0..) |*b, i| b.* = @intCast(i & 0xff);
    const want = poly1305.mac(&key, &msg);
    for ([_]usize{ 1, 3, 7, 16, 31, 64 }) |step| {
        var p = poly1305.Poly1305.init(&key);
        var i: usize = 0;
        while (i < msg.len) : (i += step) {
            p.update(msg[i..@min(i + step, msg.len)]);
        }
        const got = p.finalize();
        try testing.expectEqualSlices(u8, &want, &got);
    }
}

// Case 7: ChaCha20-Poly1305 AEAD, RFC 8439 section 2.8.2.
test "case 7: ChaCha20-Poly1305 AEAD RFC 8439 2.8.2" {
    const a = testing.allocator;
    const key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    const nonce = hex("070000004041424344454647");
    const ad = hex("50515253c0c1c2c3c4c5c6c7");
    const pt = "Ladies and Gentlemen of the class of '99: " ++
        "If I could offer you only one tip for the future, sunscreen would be it.";
    const want_ct = try hexAlloc(a, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" ++
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" ++
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" ++
        "3ff4def08e4b7a9de576d26586cec64b6116");
    defer a.free(want_ct);
    const want_tag = hex("1ae10b594f09e26a7e902ecbd0600691");

    const res = try aead.seal(a, .chacha20, &key, &nonce, &ad, pt);
    defer a.free(res.ciphertext);
    try testing.expectEqualSlices(u8, want_ct, res.ciphertext);
    try testing.expectEqualSlices(u8, &want_tag, &res.tag);

    const got = try aead.open(a, .chacha20, &key, &nonce, &ad, res.ciphertext, &res.tag);
    defer a.free(got);
    try testing.expectEqualSlices(u8, pt, got);
}

// Case 8: XChaCha20-Poly1305 AEAD draft vector + round-trip.
test "case 8: XChaCha20-Poly1305 AEAD draft vector" {
    const a = testing.allocator;
    const key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    const nonce = hex("404142434445464748494a4b4c4d4e4f5051525354555657");
    const ad = hex("50515253c0c1c2c3c4c5c6c7");
    const pt = "Ladies and Gentlemen of the class of '99: " ++
        "If I could offer you only one tip for the future, sunscreen would be it.";
    const want_ct = try hexAlloc(a, "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb" ++
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452" ++
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9" ++
        "21f9664c97637da9768812f615c68b13b52e");
    defer a.free(want_ct);
    const want_tag = hex("c0875924c1c7987947deafd8780acf49");

    const res = try aead.seal(a, .xchacha20, &key, &nonce, &ad, pt);
    defer a.free(res.ciphertext);
    try testing.expectEqualSlices(u8, want_ct, res.ciphertext);
    try testing.expectEqualSlices(u8, &want_tag, &res.tag);

    const got = try aead.open(a, .xchacha20, &key, &nonce, &ad, res.ciphertext, &res.tag);
    defer a.free(got);
    try testing.expectEqualSlices(u8, pt, got);
}

// Case 9: ChaCha8/12-Poly1305 AEAD known-answer (from the Go/TS test).
test "case 9: ChaCha8/12-Poly1305 AEAD known-answer" {
    const a = testing.allocator;
    const key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    const nonce = hex("070000004041424344454647");
    const ad = hex("50515253c0c1c2c3c4c5c6c7");
    const pt = "Ladies and Gentlemen of the class of '99: " ++
        "If I could offer you only one tip for the future, sunscreen would be it.";

    const Case = struct {
        v: aead.Variant,
        ct: []const u8,
        tag: []const u8,
    };
    const cases = [_]Case{
        .{
            .v = .chacha8,
            .ct = "92a6d1239f63d2f562bd5901d90df4fc53f63a1ec5201aa80648198a6436f717" ++
                "26d646a496ea4c0dfa2ccfc994770e46e304829d1ad76490db4c27235cc6ebbf" ++
                "25003fd30da6c4b76b7a90a947226c0122e9092fc556115ff72eac3f4970c239" ++
                "bceeb55d3f61d8520c109131d5a7a1510864",
            .tag = "cae943b1d1d6ecfd13efbe36c2e356e0",
        },
        .{
            .v = .chacha12,
            .ct = "bbc935da158bf5a6b9df5259d03ff5fe6d812e72ad173a9649f4d4f3fe0c6fe9" ++
                "eb888ab6c2653641cb86516f30c5a51297625bd55c8e830d92b6a01ce8856ccb" ++
                "29206e79696ec74b132769ed276b721aaa6386864e7fc192ee2d681e364786a6" ++
                "db7c1d691ab8b0382b60a2378bd7d4d631d8",
            .tag = "ba2ded46daca2bd2bbdb67e4a3363e87",
        },
    };
    for (cases) |c| {
        const want_ct = try hexAlloc(a, c.ct);
        defer a.free(want_ct);
        const want_tag = try hexAlloc(a, c.tag);
        defer a.free(want_tag);
        const res = try aead.seal(a, c.v, &key, &nonce, &ad, pt);
        defer a.free(res.ciphertext);
        try testing.expectEqualSlices(u8, want_ct, res.ciphertext);
        try testing.expectEqualSlices(u8, want_tag, &res.tag);
        const got = try aead.open(a, c.v, &key, &nonce, &ad, res.ciphertext, &res.tag);
        defer a.free(got);
        try testing.expectEqualSlices(u8, pt, got);
    }
}

// Case 10: every variant round-trips, rejects a flipped ciphertext byte, rejects
// wrong AAD.
test "case 10: every variant round-trips and rejects tampering" {
    const a = testing.allocator;
    var key: [32]u8 = .{0x33} ** 32;
    const ad = "associated";
    const pt = "every variant must round-trip and reject tampering";

    for ([_]aead.Variant{ .chacha8, .chacha12, .chacha20, .xchacha20 }) |v| {
        const nonce = try a.alloc(u8, v.nonceLen());
        defer a.free(nonce);
        @memset(nonce, 0x44);

        const res = try aead.seal(a, v, &key, nonce, ad, pt);
        defer a.free(res.ciphertext);
        try testing.expect(!std.mem.eql(u8, res.ciphertext, pt));

        const got = try aead.open(a, v, &key, nonce, ad, res.ciphertext, &res.tag);
        defer a.free(got);
        try testing.expectEqualSlices(u8, pt, got);

        // Flipped ciphertext byte rejected.
        const bad = try a.dupe(u8, res.ciphertext);
        defer a.free(bad);
        bad[0] ^= 1;
        try testing.expectError(aead.Error.AuthFailed, aead.open(a, v, &key, nonce, ad, bad, &res.tag));

        // Wrong AAD rejected.
        try testing.expectError(aead.Error.AuthFailed, aead.open(a, v, &key, nonce, "other", res.ciphertext, &res.tag));
    }
}

// Case 11: wrong nonce length rejected.
test "case 11: wrong nonce length rejected" {
    const a = testing.allocator;
    var key: [32]u8 = .{0} ** 32;
    var n24: [24]u8 = .{0} ** 24;
    var n12: [12]u8 = .{0} ** 12;
    try testing.expectError(aead.Error.BadNonceLength, aead.seal(a, .chacha20, &key, &n24, &.{}, "x"));
    try testing.expectError(aead.Error.BadNonceLength, aead.seal(a, .xchacha20, &key, &n12, &.{}, "x"));
}

// Case 12: empty plaintext with empty AAD round-trips for every variant.
test "case 12: empty plaintext and AAD round-trips" {
    const a = testing.allocator;
    var key: [32]u8 = .{0x55} ** 32;
    for ([_]aead.Variant{ .chacha8, .chacha12, .chacha20, .xchacha20 }) |v| {
        const nonce = try a.alloc(u8, v.nonceLen());
        defer a.free(nonce);
        @memset(nonce, 0x66);
        const res = try aead.seal(a, v, &key, nonce, &.{}, &.{});
        defer a.free(res.ciphertext);
        try testing.expectEqual(@as(usize, 0), res.ciphertext.len);
        const got = try aead.open(a, v, &key, nonce, &.{}, res.ciphertext, &res.tag);
        defer a.free(got);
        try testing.expectEqual(@as(usize, 0), got.len);
    }
}

// Case 13: in-place and allocating AEAD forms agree.
test "case 13: in-place and allocating forms agree" {
    const a = testing.allocator;
    var key: [32]u8 = .{0x77} ** 32;
    const pt = "in-place must match allocating";
    const ad = "hdr";
    for ([_]aead.Variant{ .chacha8, .chacha12, .chacha20, .xchacha20 }) |v| {
        const nonce = try a.alloc(u8, v.nonceLen());
        defer a.free(nonce);
        @memset(nonce, 0x88);

        // Allocating form.
        const res = try aead.seal(a, v, &key, nonce, ad, pt);
        defer a.free(res.ciphertext);

        // In-place form on a copy.
        var buf: [pt.len]u8 = undefined;
        @memcpy(&buf, pt);
        const tag = try aead.sealInPlace(v, &key, nonce, ad, &buf);
        try testing.expectEqualSlices(u8, res.ciphertext, &buf);
        try testing.expectEqualSlices(u8, &res.tag, &tag);

        // openInPlace recovers the plaintext.
        try aead.openInPlace(v, &key, nonce, ad, &buf, &tag);
        try testing.expectEqualSlices(u8, pt, &buf);
    }
}

// Cross-port CLI fixtures: the library must reproduce the exact ct||tag the other
// ports' CLIs emit, and the signet tag fixture, for the spec's fixed inputs.
test "cross-port: four encrypt fixtures and signet tag" {
    const a = testing.allocator;
    const key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const n12 = hex("000000000000000000000000");
    const n24 = hex("000000000000000000000000000000000000000000000000");
    const ad = hex("f0f1f2f3");
    const pt = "foxtrot cross-port vector";

    const Fixture = struct {
        v: aead.Variant,
        nonce: []const u8,
        sealed: []const u8,
    };
    const fixtures = [_]Fixture{
        .{ .v = .chacha8, .nonce = &n12, .sealed = "1075167bbaddcc7996db9cdd642705f6c2c403b81cb411f440954f321ee0bb5a7eedb07a1390c02235" },
        .{ .v = .chacha12, .nonce = &n12, .sealed = "0a95e2d4f15406c0b82e7a214efcf32947fa2c9d4b7810277613138eaeadec62ce2f5adf369daf62e1" },
        .{ .v = .chacha20, .nonce = &n12, .sealed = "7ed73a45df89d2f170133312dc6e3e488ac5d38384ce2f339e7701cc452b218529c101ffda6136f1c7" },
        .{ .v = .xchacha20, .nonce = &n24, .sealed = "f369f4b39ee7913975fc104a9f3b4e854ec88de51ff33964b9db8440ad6e248b8d2494d24cae73be46" },
    };
    for (fixtures) |f| {
        const want = try hexAlloc(a, f.sealed);
        defer a.free(want);
        const res = try aead.seal(a, f.v, &key, f.nonce, &ad, pt);
        defer a.free(res.ciphertext);
        const got = try a.alloc(u8, res.ciphertext.len + 16);
        defer a.free(got);
        @memcpy(got[0..res.ciphertext.len], res.ciphertext);
        @memcpy(got[res.ciphertext.len..], &res.tag);
        try testing.expectEqualSlices(u8, want, got);
        // And decrypt round-trips.
        const back = try aead.open(a, f.v, &key, f.nonce, &ad, res.ciphertext, &res.tag);
        defer a.free(back);
        try testing.expectEqualSlices(u8, pt, back);
    }

    const sig_want = hex("83cd6bfd223adbc282d0066c8cc53223");
    const sig = poly1305.mac(&key, pt);
    try testing.expectEqualSlices(u8, &sig_want, &sig);
}
