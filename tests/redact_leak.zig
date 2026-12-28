//! Black-box checks that `caisson.redact` never lets raw secret bytes rest anywhere.
//!
//! Output equality alone would miss bytes left behind in a buffer, so every check scans the
//! whole sink buffer and the whole workspace for any `WINDOW` consecutive bytes of the secret.
const std = @import("std");
const caisson = @import("caisson");
const Io = std.Io;
const redact = caisson.redact;
const testing = std.testing;

const WINDOW = 8;

/// Credential shapes joined at comptime, so secret scanners ignore this file.
const FAKE_BODY = "0aZ1bY2cX3dW4eV5fU6g";
const FAKE_GITHUB = "gh" ++ "p_" ++ FAKE_BODY;
const FAKE_BEARER = "eyJ" ++ FAKE_BODY ++ ".x-y_z";
const FAKE_PEM_BODY = "MC4CAQAwBQYDK2Vw" ++ "BCIEIJ1hsZ3v";
const FAKE_PEM = "-----BEGIN " ++ "PRIVATE KEY-----\n" ++ FAKE_PEM_BODY ++ "\n-----END " ++ "PRIVATE KEY-----";

fn holdsPartOf(memory: []const u8, secret: []const u8) bool {
    if (secret.len < WINDOW) return std.mem.indexOf(u8, memory, secret) != null;
    for (0..secret.len - WINDOW + 1) |i| {
        if (std.mem.indexOf(u8, memory, secret[i..][0..WINDOW]) != null) return true;
    }
    return false;
}

/// A real capability handle, whose shape no built-in pattern matches, and a real age identity,
/// which is found with or without being registered.
const RealSecrets = struct {
    handle_buf: [caisson.capability_handle.MAX_HANDLE_LEN]u8,
    handle_len: usize,
    identity_buf: [128]u8,
    identity_len: usize,

    fn create() !RealSecrets {
        var self: RealSecrets = undefined;
        var key: [caisson.capability_handle.KEY_LEN]u8 = undefined;
        for (&key, 0..) |*b, i| b.* = @truncate(i *% 41 +% 5);
        const minted = try caisson.capability_handle.mint(&key, .{
            .capsule_id = key[0..@sizeOf(caisson.revocation.CapsuleId)].*,
            .issued_at = 1_700_000_000,
            .expires_at = 1_700_003_600,
            .epoch = 1,
            .scope = .{
                .host = "api.example.com",
                .method_mask = .{ .post = true },
                .path_prefix = "/v1",
                .inject_mode = .bearer_header,
                .runner_id = "runner-1",
                .class_tags = &.{},
            },
        }, &self.handle_buf);
        self.handle_len = minted.len;

        var seed: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
        defer seed.deinit();
        try seed.copyFromSlice(key[0..caisson.bech32.PQ_IDENTITY_SEED_LEN]);
        const encoded = try caisson.bech32.encodePqIdentity(&seed, &self.identity_buf);
        self.identity_len = encoded.len;
        return self;
    }

    fn handle(self: *const RealSecrets) []const u8 {
        return self.handle_buf[0..self.handle_len];
    }

    fn identity(self: *const RealSecrets) []const u8 {
        return self.identity_buf[0..self.identity_len];
    }
};

/// A redactor over a zeroed sink and the smallest legal workspace.
const Probe = struct {
    sink_buf: [512]u8,
    workspace_buf: [2048]u8,
    workspace_len: usize,
    sink: Io.Writer,
    redactor: redact.Redactor,

    /// `self` must stay in place, because the redactor points into it.
    fn start(self: *Probe, sink_capacity: usize, secrets: []const []const u8) !void {
        self.sink_buf = @splat(0);
        self.workspace_buf = @splat(0);
        self.workspace_len = redact.workspaceLen(secrets);
        self.sink = .fixed(self.sink_buf[0..sink_capacity]);
        self.redactor = try .init(&self.sink, self.workspace_buf[0..self.workspace_len], secrets);
    }

    fn expectSinkClean(self: *const Probe, secret: []const u8) !void {
        try testing.expect(!holdsPartOf(&self.sink_buf, secret));
    }

    fn expectAllClean(self: *const Probe, secret: []const u8) !void {
        try self.expectSinkClean(secret);
        try testing.expect(!holdsPartOf(self.workspace_buf[0..self.workspace_len], secret));
    }
};

/// Splits `before ++ secret ++ after` at every offset, with and without a flush at the split.
fn expectEverySplitRedacted(
    before: []const u8,
    secret: []const u8,
    after: []const u8,
    registered: []const []const u8,
) !void {
    var text_buf: [512]u8 = undefined;
    const text = try std.fmt.bufPrint(&text_buf, "{s}{s}{s}", .{ before, secret, after });
    var want_buf: [512]u8 = undefined;
    const want = try std.fmt.bufPrint(&want_buf, "{s}{s}{s}", .{ before, redact.MARKER, after });

    for (0..text.len + 1) |split| {
        for ([_]bool{ false, true }) |flush_at_split| {
            var probe: Probe = undefined;
            try probe.start(probe.sink_buf.len, registered);
            defer probe.redactor.deinit();
            const w = &probe.redactor.writer;

            try w.writeAll(text[0..split]);
            if (flush_at_split) try w.flush();
            // The workspace may still hold the start of a secret here. The sink may not.
            try probe.expectSinkClean(secret);

            try w.writeAll(text[split..]);
            try w.flush();
            try probe.expectAllClean(secret);

            try probe.redactor.finish();
            try probe.expectAllClean(secret);
            try testing.expectEqualStrings(want, probe.sink.buffered());
        }
    }
}

test "redact_leak: a registered secret split at any offset leaves no trace" {
    const real: RealSecrets = try .create();
    for ([_][]const u8{ real.handle(), real.identity(), "hunter2-hunter3" }) |secret| {
        try expectEverySplitRedacted("token=", secret, " done\n", &.{secret});
    }
}

test "redact_leak: an unregistered credential split at any offset leaves no trace" {
    const real: RealSecrets = try .create();
    try expectEverySplitRedacted("id: ", real.identity(), "\n", &.{});
    try expectEverySplitRedacted("a ", FAKE_GITHUB, " b", &.{});
    try expectEverySplitRedacted("Authorization: Bearer ", FAKE_BEARER, "\r\n", &.{});
    try expectEverySplitRedacted("key:\n", FAKE_PEM, "\n", &.{});
}

test "redact_leak: flushing after every byte leaves no trace in the sink" {
    const real: RealSecrets = try .create();
    for ([_][]const u8{ real.handle(), real.identity(), FAKE_GITHUB }) |secret| {
        var probe: Probe = undefined;
        try probe.start(probe.sink_buf.len, &.{secret});
        defer probe.redactor.deinit();
        for ([_][]const u8{ "x ", secret, " y" }) |part| for (part) |byte| {
            try probe.redactor.writer.writeByte(byte);
            try probe.redactor.writer.flush();
            try probe.expectSinkClean(secret);
        };
        try probe.expectAllClean(secret);
        try probe.redactor.finish();
        try probe.expectAllClean(secret);
        try testing.expectEqualStrings("x " ++ redact.MARKER ++ " y", probe.sink.buffered());
    }
}

test "redact_leak: deinit without finish wipes the workspace and writes nothing" {
    const real: RealSecrets = try .create();
    const secret = real.identity();
    for (0..secret.len + 1) |cut| {
        var probe: Probe = undefined;
        try probe.start(probe.sink_buf.len, &.{secret});
        try probe.redactor.writer.writeAll(secret[0..cut]);
        // Proves that the scan below looks where the raw bytes were.
        try testing.expectEqual(cut >= WINDOW, holdsPartOf(&probe.workspace_buf, secret));

        probe.redactor.deinit();
        try probe.expectAllClean(secret);
        try testing.expect(caisson.wipe.isAllZero(&probe.workspace_buf));
        try testing.expectEqual(0, probe.sink.end);
    }
}

test "redact_leak: a secret cut off by finish leaves no trace" {
    const real: RealSecrets = try .create();
    const secret = real.handle();
    for (WINDOW..secret.len) |cut| {
        var probe: Probe = undefined;
        try probe.start(probe.sink_buf.len, &.{secret});
        defer probe.redactor.deinit();
        try probe.redactor.writer.writeAll(secret[0..cut]);
        try probe.redactor.writer.flush();
        try probe.expectSinkClean(secret);
        try probe.redactor.finish();
        try probe.expectAllClean(secret);
        try testing.expectEqualStrings(redact.MARKER, probe.sink.buffered());
    }
}

test "redact_leak: a sink that fails at any byte leaves no trace" {
    const real: RealSecrets = try .create();
    const secret = real.handle();
    const want_len = "id ".len + redact.MARKER.len + " end".len;
    for (0..want_len) |capacity| {
        var probe: Probe = undefined;
        try probe.start(capacity, &.{secret});
        defer probe.redactor.deinit();
        const w = &probe.redactor.writer;
        try testing.expectError(error.WriteFailed, writeAndFlush(w, &.{ "id ", secret, " end" }));
        try probe.expectAllClean(secret);

        try testing.expectError(error.WriteFailed, writeAndFlush(w, &.{secret}));
        try testing.expectError(error.WriteFailed, probe.redactor.finish());
        try probe.expectAllClean(secret);
    }
}

fn writeAndFlush(w: *Io.Writer, parts: []const []const u8) Io.Writer.Error!void {
    for (parts) |part| try w.writeAll(part);
    try w.flush();
}

test "redact_leak: vectored, splatted and formatted writes leave no trace" {
    const real: RealSecrets = try .create();
    const secret = real.identity();
    var probe: Probe = undefined;
    try probe.start(probe.sink_buf.len, &.{secret});
    defer probe.redactor.deinit();
    const w = &probe.redactor.writer;

    var parts = [_][]const u8{ "v:", secret[0..5], secret[5..40], secret[40..], ";" };
    try w.writeVecAll(&parts);
    try w.print("p:{s};q:{s}{s};", .{ secret, secret[0..9], secret[9..] });
    var splat = [_][]const u8{ "s:", secret };
    try w.writeSplatAll(&splat, 3);
    try w.writeAll(";");
    try w.flush();
    try probe.expectAllClean(secret);
    try probe.redactor.finish();
    try probe.expectAllClean(secret);

    const m = redact.MARKER;
    try testing.expectEqualStrings("v:" ++ m ++ ";p:" ++ m ++ ";q:" ++ m ++ ";s:" ++ m ++ ";", probe.sink.buffered());
}

test "redact_leak: a redactor inside a redactor removes both secrets" {
    const real: RealSecrets = try .create();
    const text_parts = [_][]const u8{ "h=", real.handle(), " i=", real.identity(), " z" };
    var text_buf: [512]u8 = undefined;
    var text_writer: Io.Writer = .fixed(&text_buf);
    for (text_parts) |part| try text_writer.writeAll(part);
    const text = text_writer.buffered();

    for (0..text.len + 1) |split| {
        var outer: Probe = undefined;
        try outer.start(outer.sink_buf.len, &.{real.handle()});
        defer outer.redactor.deinit();
        const inner_secrets = [_][]const u8{real.identity()};
        var workspace: [2048]u8 = @splat(0);
        const inner_len = redact.workspaceLen(&inner_secrets);
        var inner: redact.Redactor = try .init(&outer.redactor.writer, workspace[0..inner_len], &inner_secrets);
        defer inner.deinit();

        try inner.writer.writeAll(text[0..split]);
        try inner.writer.flush();
        try outer.expectSinkClean(real.handle());
        // The inner layer must also keep its secret from the outer workspace.
        try outer.expectAllClean(real.identity());
        try inner.writer.writeAll(text[split..]);
        try inner.finish();
        try outer.redactor.finish();

        for ([_][]const u8{ real.handle(), real.identity() }) |secret| {
            try outer.expectAllClean(secret);
            try testing.expect(!holdsPartOf(workspace[0..inner_len], secret));
        }
        try testing.expectEqualStrings("h=" ++ redact.MARKER ++ " i=" ++ redact.MARKER ++ " z", outer.sink.buffered());
    }
}

test "redact_leak: layer wipes its workspace when the body succeeds and when it fails" {
    const Body = struct {
        fn succeed(secret: []const u8, w: *Io.Writer) !void {
            try w.print("a {s} b", .{secret});
        }
        fn fail(secret: []const u8, w: *Io.Writer) !void {
            try w.print("a {s} {s}", .{ secret, secret[0 .. secret.len - 1] });
            return error.Boom;
        }
    };
    const real: RealSecrets = try .create();
    const secret = real.handle();
    var sink_buf: [512]u8 = @splat(0);
    var workspace: [2048]u8 = undefined;

    var sink: Io.Writer = .fixed(&sink_buf);
    try redact.layer(&sink, &workspace, &.{secret}, secret, Body.succeed);
    try testing.expectEqualStrings("a " ++ redact.MARKER ++ " b", sink.buffered());
    try testing.expect(caisson.wipe.isAllZero(&workspace));

    sink_buf = @splat(0);
    sink = .fixed(&sink_buf);
    try testing.expectError(error.Boom, redact.layer(&sink, &workspace, &.{secret}, secret, Body.fail));
    try testing.expect(!holdsPartOf(&sink_buf, secret));
    try testing.expect(caisson.wipe.isAllZero(&workspace));
}
