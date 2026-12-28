//! A streaming `std.Io.Writer` wrapper that replaces secrets with `MARKER`.
//!
//! It finds the exact secrets the caller registers, and text shaped like a common
//! credential: age identities, GitHub, AWS and `sk-` keys, bearer tokens and PEM private
//! keys. The output does not depend on how the input was split into writes or flushes.
//!
//! Nothing here allocates, so there is no out-of-memory path. The caller owns the
//! workspace and the secrets. Unredacted input is held in the workspace, which is wiped as
//! soon as each byte is decided. The redactor itself keeps the first byte of each registered
//! secret, the last byte it decided, and the label of a PEM block while that block is open.
//! These are wiped, along with the workspace, on `finish`, `deinit` or a failure of `out`.
//!
//! Limits:
//! - Exact secrets match byte for byte. Base64, percent-encoded, JSON-escaped or
//!   otherwise transformed copies are not found. Register those forms as well.
//! - Comparing an exact secret takes no early exit, but only runs where the first byte
//!   matches, so timing can reveal where first bytes occur. Credential patterns are
//!   matched in variable time.
//! - Patterns are heuristics. They can miss a credential and can redact harmless text,
//!   such as a long word after "Bearer ".
//! - A PEM private key without an END line for the same label redacts everything to the
//!   end of the stream.
//! - Work per byte grows with the lengths of the secrets that start with that byte.

const std = @import("std");
const wipe = @import("wipe.zig");
const Io = std.Io;

/// Written once in place of each contiguous run of redacted bytes.
pub const MARKER = "[REDACTED]";

/// A stream that ends with at least this many leading bytes of a secret has them redacted.
const MIN_TRUNCATED: usize = 8;
const MIN_BODY: usize = 16;
const MIN_BEARER_BODY: usize = 8;

const PEM_BEGIN = "-----BEGIN ";
const PEM_END = "-----END ";
const PEM_DASHES = "-----";
const MAX_PEM_LABEL: usize = 64;

/// Bytes needed to decide any credential pattern. The PEM BEGIN line is the longest.
const PATTERN_WINDOW: usize = PEM_BEGIN.len + MAX_PEM_LABEL + PEM_DASHES.len;

const INDEX_MAX: usize = std.math.maxInt(u8);

const ByteSet = std.bit_set.ArrayBitSet(u64, 256);

/// Token alphabets, one bit each, so a run can accept the union of several.
const Class = struct {
    const alnum: u8 = 1 << 0;
    const upper_digit: u8 = 1 << 1;
    const word: u8 = 1 << 2; // alnum and '_'
    const word_dash: u8 = 1 << 3; // alnum, '_' and '-'
    const jwt: u8 = 1 << 4; // alnum, '_', '-' and '.'
    const bearer: u8 = 1 << 5; // RFC 6750 token68

    const table: [256]u8 = blk: {
        @setEvalBranchQuota(10_000);
        var t: [256]u8 = @splat(0);
        for (&t, 0..) |*bits, i| {
            const c: u8 = i;
            if (std.ascii.isUpper(c) or std.ascii.isDigit(c)) bits.* |= upper_digit;
            if (std.ascii.isAlphanumeric(c)) bits.* |= alnum | word | word_dash | jwt | bearer;
            switch (c) {
                '_' => bits.* |= word | word_dash | jwt | bearer,
                '-' => bits.* |= word_dash | jwt | bearer,
                '.' => bits.* |= jwt | bearer,
                '~', '+', '/', '=' => bits.* |= bearer,
                else => {},
            }
        }
        break :blk t;
    };

    fn has(c: u8, classes: u8) bool {
        return table[c] & classes != 0;
    }
};

const Pattern = struct {
    prefix: []const u8,
    class: u8,
    /// Inside a longer word, also require a digit or an uppercase letter in the body.
    /// This keeps words such as "risk-management" readable.
    strict_in_word: bool = false,
};

const patterns = [_]Pattern{
    .{ .prefix = "ghp_", .class = Class.alnum },
    .{ .prefix = "gho_", .class = Class.alnum },
    .{ .prefix = "ghu_", .class = Class.alnum },
    // Installation tokens are now `ghs_<app id>_<JWT>`.
    .{ .prefix = "ghs_", .class = Class.jwt },
    .{ .prefix = "ghr_", .class = Class.alnum },
    .{ .prefix = "github_pat_", .class = Class.word },
    .{ .prefix = "AKIA", .class = Class.upper_digit },
    .{ .prefix = "ASIA", .class = Class.upper_digit },
    // Caisson's own age identities, post-quantum and X25519. Both are always uppercase.
    .{ .prefix = "AGE-SECRET-KEY-PQ-1", .class = Class.upper_digit },
    .{ .prefix = "AGE-SECRET-KEY-1", .class = Class.upper_digit },
    .{ .prefix = "sk-", .class = Class.word_dash, .strict_in_word = true },
};

const BEARER_WORD = "bearer";
const BEARER_ARMED: u8 = BEARER_WORD.len + 1;

const Match = union(enum) {
    none,
    /// More input is needed to decide.
    partial,
    /// Number of bytes matched.
    len: usize,
};

/// Everything carried between pumps. It has no pointers, so `close` wipes it as a value.
const State = struct {
    /// Bytes from here on that belong to a matched exact secret or PEM line.
    cover: usize = 0,
    /// Bytes from here on that belong to the matched start of a token.
    token_min: usize = 0,
    /// Alphabets of the token being dropped. Zero outside a token.
    token_class: u8 = 0,
    /// Matched letters of "bearer", or `BEARER_ARMED` after the word and a blank.
    bearer: u8 = 0,
    prev: u8 = 0,
    in_pem: bool = false,
    /// Label of the open PEM block. Only an END line with the same label closes it.
    pem_label: [MAX_PEM_LABEL]u8 = @splat(0),
    pem_label_len: usize = 0,
    /// The last consumed byte was redacted, so its marker is already written.
    redacting: bool = false,
    /// First bytes of the exact secrets.
    first: ByteSet = .empty,
    /// For each byte in `first`, the first and last index of the secrets starting with it.
    /// Indexes stop at `INDEX_MAX`, which as a last index means "to the end".
    from: [256]u8 = @splat(0),
    last: [256]u8 = @splat(0),
    /// First bytes of anything that needs a closer look.
    interesting: ByteSet = .empty,

    fn idle(s: *const State) bool {
        return s.cover == 0 and s.token_class == 0 and s.bearer == 0 and !s.in_pem;
    }

    fn consume(s: *State, c: u8) void {
        s.cover -|= 1;
        s.token_min -|= 1;
        s.prev = c;
        s.feedBearer(c);
    }

    fn feedBearer(s: *State, c: u8) void {
        const lower = std.ascii.toLower(c);
        const blank = c == ' ' or c == '\t';
        if (s.bearer >= BEARER_WORD.len and blank) {
            s.bearer = BEARER_ARMED;
        } else if (s.bearer < BEARER_WORD.len and lower == BEARER_WORD[s.bearer]) {
            s.bearer += 1;
        } else {
            s.bearer = @intFromBool(lower == BEARER_WORD[0]);
        }
    }
};

fn maxWindow(secrets: []const []const u8) usize {
    var window = PATTERN_WINDOW;
    for (secrets) |secret| window = @max(window, secret.len);
    return window;
}

/// Smallest workspace `Redactor.init` accepts for `secrets`: twice the most bytes that
/// can be undecided at once. A larger one, such as a few KiB, means fewer writes to `out`.
pub fn workspaceLen(secrets: []const []const u8) usize {
    return maxWindow(secrets) *| 2;
}

pub const InitError = error{WorkspaceTooSmall};

pub const Redactor = struct {
    /// Write here. Pass `&r.writer` on only once the redactor is at its final address.
    ///
    /// `flush` forwards everything already decided and holds back a tail that could be
    /// the start of a secret. Only `finish` resolves that tail.
    writer: Io.Writer,
    out: *Io.Writer,
    workspace: []u8,
    secrets: []const []const u8,
    state: State,
    status: Status,

    const Status = enum { open, finished, failed };

    /// Borrows `workspace` and `secrets`, which must not overlap and must outlive the
    /// redactor. Do not change either while it is in use. Empty secrets are ignored.
    pub fn init(out: *Io.Writer, workspace: []u8, secrets: []const []const u8) InitError!Redactor {
        if (workspace.len < workspaceLen(secrets)) return error.WorkspaceTooSmall;
        var state: State = .{};
        for (secrets, 0..) |secret, i| {
            if (secret.len == 0) continue;
            const c = secret[0];
            const index: u8 = @intCast(@min(i, INDEX_MAX));
            if (!state.first.isSet(c)) state.from[c] = index;
            state.last[c] = index;
            state.first.set(c);
        }
        state.interesting = state.first;
        for (&patterns) |*p| state.interesting.set(p.prefix[0]);
        for ("-bB") |c| state.interesting.set(c);
        return .{
            .writer = .{
                .vtable = &.{ .drain = drain, .flush = flush, .rebase = rebase },
                .buffer = workspace,
            },
            .out = out,
            .workspace = workspace,
            .secrets = secrets,
            .state = state,
            .status = .open,
        };
    }

    /// Ends the stream: decides and writes the held tail, wipes the workspace and
    /// flushes `out`. A tail that is a secret cut short after 8 or more bytes is
    /// redacted. Later writes fail, and a second successful `finish` does nothing.
    pub fn finish(r: *Redactor) Io.Writer.Error!void {
        switch (r.status) {
            .open => {},
            .finished => return,
            .failed => return error.WriteFailed,
        }
        try r.pump(r.writer.end, true);
        std.debug.assert(r.writer.end == 0);
        r.out.flush() catch return r.fail();
        r.close(.finished);
    }

    /// Wipes the workspace and the state. Without a `finish`, anything still buffered is
    /// dropped, never written. After a `finish` or a failure of `out` both are already
    /// wiped, and this leaves them alone.
    pub fn deinit(r: *Redactor) void {
        if (r.status == .open) r.close(.failed);
    }

    fn close(r: *Redactor, status: Status) void {
        wipe.slice(r.workspace);
        wipe.value(State, &r.state);
        r.writer.buffer = &.{};
        r.writer.end = 0;
        r.status = status;
    }

    fn fail(r: *Redactor) error{WriteFailed} {
        r.close(.failed);
        return error.WriteFailed;
    }

    fn fromWriter(w: *Io.Writer) *Redactor {
        return @alignCast(@fieldParentPtr("writer", w));
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const r = fromWriter(w);
        if (r.status != .open) return error.WriteFailed;
        var total: usize = 0;
        for (data[0 .. data.len - 1]) |bytes| {
            try r.append(bytes);
            total += bytes.len;
        }
        const last = data[data.len - 1];
        if (last.len == 1) {
            var left = splat;
            while (left > 0) {
                const dest = try r.space();
                const n = @min(left, dest.len);
                @memset(dest[0..n], last[0]);
                w.end += n;
                left -= n;
            }
        } else if (last.len > 1) {
            for (0..splat) |_| try r.append(last);
        }
        total += last.len * splat;
        if (total == 0) try r.pump(w.end, false);
        return total;
    }

    fn append(r: *Redactor, bytes: []const u8) Io.Writer.Error!void {
        var rest = bytes;
        while (rest.len > 0) {
            const dest = try r.space();
            const n = @min(rest.len, dest.len);
            @memcpy(dest[0..n], rest[0..n]);
            r.writer.end += n;
            rest = rest[n..];
        }
    }

    /// Returns the free part of the window, never empty. At most half of the window can
    /// be undecided, so a pump always makes room.
    fn space(r: *Redactor) Io.Writer.Error![]u8 {
        if (r.writer.end == r.writer.buffer.len) try r.pump(r.writer.end, false);
        return r.writer.buffer[r.writer.end..];
    }

    fn flush(w: *Io.Writer) Io.Writer.Error!void {
        const r = fromWriter(w);
        switch (r.status) {
            .open => {},
            .finished => return,
            .failed => return error.WriteFailed,
        }
        try r.pump(w.end, false);
        r.out.flush() catch return r.fail();
    }

    fn rebase(w: *Io.Writer, preserve: usize, capacity: usize) Io.Writer.Error!void {
        const r = fromWriter(w);
        if (r.status != .open) return error.WriteFailed;
        try r.pump(w.end -| preserve, false);
        if (w.buffer.len - w.end < capacity) return error.WriteFailed;
    }

    /// Decides the bytes before `limit`, up to the first one that needs more input.
    /// Forwards the clean ones, moves the rest to the front and wipes the vacated end.
    /// Bytes from `limit` on may still change, so they decide nothing.
    fn pump(r: *Redactor, limit: usize, eof: bool) Io.Writer.Error!void {
        const s = &r.state;
        const buf = r.writer.buffer[0..r.writer.end];
        var i: usize = 0;
        var clean_start: usize = 0;
        while (i < limit) {
            if (s.idle() and !s.interesting.isSet(buf[i])) {
                if (s.redacting) {
                    s.redacting = false;
                    clean_start = i;
                }
                i += 1;
                while (i < limit and !s.interesting.isSet(buf[i])) i += 1;
                s.prev = buf[i - 1];
                continue;
            }
            const redacted = r.step(buf[i..limit], eof) orelse break;
            if (redacted and !s.redacting) {
                r.emit(buf[clean_start..i]) catch return r.fail();
                r.emit(MARKER) catch return r.fail();
            } else if (!redacted and s.redacting) {
                clean_start = i;
            }
            s.redacting = redacted;
            i += 1;
        }
        if (!s.redacting) r.emit(buf[clean_start..i]) catch return r.fail();

        if (i == 0) return;
        const held = buf.len - i;
        @memmove(buf[0..held], buf[i..]);
        wipe.slice(buf[held..]);
        r.writer.end = held;
    }

    fn emit(r: *Redactor, bytes: []const u8) Io.Writer.Error!void {
        if (bytes.len > 0) try r.out.writeAll(bytes);
    }

    /// Consumes `rest[0]` and returns whether it is redacted. Returns null and changes
    /// nothing if that depends on bytes that have not arrived.
    fn step(r: *Redactor, rest: []const u8, eof: bool) ?bool {
        const s = &r.state;
        const c = rest[0];

        const exact = if (s.first.isSet(c)) r.matchExact(rest, eof) orelse return null else 0;

        if (s.in_pem) {
            const end_len = resolve(matchPem(rest, PEM_END), eof) orelse return null;
            s.cover = @max(s.cover, exact);
            if (end_len > 0 and std.mem.eql(u8, pemLabel(rest, PEM_END, end_len), s.pem_label[0..s.pem_label_len])) {
                s.cover = @max(s.cover, end_len);
                s.in_pem = false;
                wipe.slice(&s.pem_label);
                s.pem_label_len = 0;
            }
            s.consume(c);
            return true;
        }

        var token_len: usize = 0;
        var token_class: u8 = 0;
        inline for (patterns) |p| {
            if (c == p.prefix[0]) {
                const len = resolve(matchPattern(p, rest, s.prev), eof) orelse return null;
                if (len > 0) {
                    token_len = len;
                    token_class = p.class;
                }
            }
        }
        if (s.bearer == BEARER_ARMED) {
            const len = resolve(matchBody(rest, Class.bearer, MIN_BEARER_BODY), eof) orelse return null;
            if (len > 0) {
                token_len = @max(token_len, len);
                token_class |= Class.bearer;
            }
        }
        const begin_len = if (c == PEM_BEGIN[0])
            resolve(matchPem(rest, PEM_BEGIN), eof) orelse return null
        else
            0;

        s.cover = @max(s.cover, exact);
        if (s.token_min == 0 and !Class.has(c, s.token_class)) s.token_class = 0;
        s.token_class |= token_class;
        s.token_min = @max(s.token_min, token_len);
        if (begin_len > 0) {
            s.in_pem = true;
            const label = pemLabel(rest, PEM_BEGIN, begin_len);
            @memcpy(s.pem_label[0..label.len], label);
            s.pem_label_len = label.len;
            s.token_class = 0;
            s.token_min = 0;
        }
        const redacted = s.cover > 0 or s.token_class != 0 or s.in_pem;
        s.consume(c);
        return redacted;
    }

    /// Length of the longest exact secret at the start of `rest`, zero for none, or null
    /// if more input could complete one.
    fn matchExact(r: *const Redactor, rest: []const u8, eof: bool) ?usize {
        const last: usize = r.state.last[rest[0]];
        const end = if (last == INDEX_MAX) r.secrets.len else last + 1;
        var longest: usize = 0;
        for (r.secrets[r.state.from[rest[0]]..end]) |secret| {
            if (secret.len == 0 or secret[0] != rest[0]) continue;
            const n = @min(secret.len, rest.len);
            if (!equal(secret[0..n], rest[0..n])) continue;
            if (n < secret.len) {
                if (!eof) return null;
                if (n < MIN_TRUNCATED) continue;
            }
            longest = @max(longest, n);
        }
        return longest;
    }
};

/// Compares all of two equally long slices, wherever they first differ. It works in words
/// because this runs on every byte that could start a secret.
fn equal(a: []const u8, b: []const u8) bool {
    std.debug.assert(a.len == b.len);
    const word = @sizeOf(u64);
    var diff: u64 = 0;
    if (a.len < word) {
        for (a, b) |x, y| diff |= x ^ y;
        return diff == 0;
    }
    var i: usize = 0;
    while (i < a.len - word) : (i += word) diff |= load(a[i..][0..word]) ^ load(b[i..][0..word]);
    // The last word may overlap the one before it.
    diff |= load(a[a.len - word ..][0..word]) ^ load(b[a.len - word ..][0..word]);
    return diff == 0;
}

fn load(bytes: *const [8]u8) u64 {
    return @bitCast(bytes.*);
}

/// Matched length, zero for none, or null if the match is still open. At the end of the
/// stream an incomplete pattern is not a match.
fn resolve(match: Match, eof: bool) ?usize {
    return switch (match) {
        .none => 0,
        .partial => if (eof) 0 else null,
        .len => |n| n,
    };
}

fn matchLiteral(rest: []const u8, comptime literal: []const u8) Match {
    if (rest.len < literal.len) {
        return if (std.mem.startsWith(u8, literal, rest)) .partial else .none;
    }
    return if (std.mem.eql(u8, rest[0..literal.len], literal)) .{ .len = literal.len } else .none;
}

fn matchBody(rest: []const u8, class: u8, min: usize) Match {
    for (rest[0..@min(rest.len, min)]) |c| {
        if (!Class.has(c, class)) return .none;
    }
    return if (rest.len < min) .partial else .{ .len = min };
}

fn matchPattern(comptime p: Pattern, rest: []const u8, prev: u8) Match {
    switch (matchLiteral(rest, p.prefix)) {
        .len => {},
        else => |m| return m,
    }
    const body = rest[p.prefix.len..];
    switch (matchBody(body, p.class, MIN_BODY)) {
        .len => {},
        else => |m| return m,
    }
    if (p.strict_in_word and Class.has(prev, Class.word_dash)) {
        for (body[0..MIN_BODY]) |c| {
            if (Class.has(c, Class.upper_digit)) break;
        } else return .none;
    }
    return .{ .len = p.prefix.len + MIN_BODY };
}

/// Matches a whole BEGIN or END line of a PEM private key.
fn matchPem(rest: []const u8, comptime head: []const u8) Match {
    switch (matchLiteral(rest, head)) {
        .len => {},
        else => |m| return m,
    }
    const after = rest[head.len..];
    var n: usize = 0;
    while (n < after.len and n < MAX_PEM_LABEL) : (n += 1) {
        if (after[n] != ' ' and !Class.has(after[n], Class.upper_digit)) break;
    }
    if (n == after.len) return .partial;
    const label = after[0..n];
    if (!std.mem.endsWith(u8, label, "PRIVATE KEY") and
        !std.mem.endsWith(u8, label, "PRIVATE KEY BLOCK")) return .none;
    return switch (matchLiteral(after[n..], PEM_DASHES)) {
        .len => |dashes| .{ .len = head.len + n + dashes },
        else => |m| m,
    };
}

/// The label of a line that `matchPem` found to be `len` bytes long.
fn pemLabel(rest: []const u8, comptime head: []const u8, len: usize) []const u8 {
    return rest[head.len .. len - PEM_DASHES.len];
}

/// Runs `body(context, writer)` with a writer that redacts into `out`, then finishes it.
///
/// If `body` fails, what it already wrote is still redacted and forwarded, and its error
/// is returned. Layers can be nested. An outer layer sees what an inner one forwards.
pub fn layer(
    out: *Io.Writer,
    workspace: []u8,
    secrets: []const []const u8,
    context: anytype,
    comptime body: anytype,
) !void {
    var r: Redactor = try .init(out, workspace, secrets);
    defer r.deinit();
    body(context, &r.writer) catch |err| {
        // The error from `body` is the cause, so it wins over a failed sink.
        r.finish() catch {};
        return err;
    };
    try r.finish();
}

const testing = std.testing;

// Credential-shaped test values are assembled here, so secret scanners ignore this file.
const T = struct {
    const body = "0123456789abcdefABCD";
    const ghp = "gh" ++ "p_" ++ body;
    const ghs_jwt = "gh" ++ "s_" ++ "1234_ey" ++ "J0eXAiOi.ey" ++ "Jpc3-MiOi_x.c2ln-bmF0_dXJl";
    const pat = "github" ++ "_pat_" ++ "11AAAA_bbbbCCCC_dddd";
    const akia = "AK" ++ "IA" ++ "ABCDEFGHIJKLMNOP";
    const asia = "AS" ++ "IA" ++ "0123456789ABCDEF";
    const age_body = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L";
    const age = "AGE-SECRET" ++ "-KEY-1" ++ age_body;
    const age_pq = "AGE-SECRET" ++ "-KEY-PQ-1" ++ age_body;
    const sk = "s" ++ "k-" ++ "proj-abc_DEF-0123456789";
    const pem_body = "\nMIIabc+/=\nAKIA\n";
    inline fn pem(comptime kind: []const u8) []const u8 {
        return "-----BEGIN " ++ kind ++ "-----" ++ pem_body ++ "-----END " ++ kind ++ "-----";
    }
};

inline fn repeat(comptime text: []const u8, comptime n: usize) *const [n * text.len]u8 {
    comptime {
        var all: [n * text.len]u8 = undefined;
        for (0..n) |i| @memcpy(all[i * text.len ..][0..text.len], text);
        const final = all;
        return &final;
    }
}

const Case = struct {
    secrets: []const []const u8 = &.{},
    in: []const u8,
    out: []const u8,
};

const M = MARKER;
const long_secret = "L0ng" ++ repeat("xyzw", 30) ++ "end";

const corpus = [_]Case{
    // Exact secrets.
    .{ .in = "", .out = "" },
    .{ .in = "plain text, nothing here\n", .out = "plain text, nothing here\n" },
    .{ .secrets = &.{"hunter2"}, .in = "pw=hunter2;", .out = "pw=" ++ M ++ ";" },
    .{ .secrets = &.{"hunter2"}, .in = "hunter2", .out = M },
    .{ .secrets = &.{"hunter2"}, .in = "hunter hunter1 xhunter2x", .out = "hunter hunter1 x" ++ M ++ "x" },
    .{ .secrets = &.{"hunter2"}, .in = "hunter2hunter2 hunter2", .out = M ++ " " ++ M },
    .{ .secrets = &.{ "abcd", "cdef" }, .in = "-abcdef-", .out = "-" ++ M ++ "-" },
    .{ .secrets = &.{ "abc", "abcdef" }, .in = "abcdef abcdeg", .out = M ++ " " ++ M ++ "deg" },
    .{ .secrets = &.{ "abcdef", "abc" }, .in = "abcdef abcdeg", .out = M ++ " " ++ M ++ "deg" },
    .{ .secrets = &.{ "abcdef", "cd" }, .in = "abcdxcd", .out = "ab" ++ M ++ "x" ++ M },
    .{ .secrets = &.{"aaa"}, .in = "aa aaa aaaaaaa b", .out = "aa " ++ M ++ " " ++ M ++ " b" },
    .{ .secrets = &.{"abab"}, .in = "xabababx aba", .out = "x" ++ M ++ "x aba" },
    .{ .secrets = &.{ "", "q", "" }, .in = "aqbqqc", .out = "a" ++ M ++ "b" ++ M ++ "c" },
    .{ .secrets = &.{""}, .in = "abc", .out = "abc" },
    .{ .secrets = &.{ "k\x00\xff\n", "\x00\x00" }, .in = "\x00k\x00\xff\n\xff\x00\x00\x00", .out = "\x00" ++ M ++ "\xff" ++ M },
    .{ .secrets = &.{long_secret}, .in = "<" ++ long_secret ++ ">", .out = "<" ++ M ++ ">" },
    // The marker is output, not input. Only text that was written is scanned.
    .{ .secrets = &.{ "RED", "pw" }, .in = "pw.[RED]", .out = M ++ ".[" ++ M ++ "]" },
    // The end of the stream cuts a secret short.
    .{ .secrets = &.{"0123456789"}, .in = "a 01234567", .out = "a " ++ M },
    .{ .secrets = &.{"0123456789"}, .in = "a 0123456", .out = "a 0123456" },
    .{ .secrets = &.{"0123456789"}, .in = "01234567 a", .out = "01234567 a" },

    // GitHub, AWS and sk- keys.
    .{ .in = "t=" ++ T.ghp ++ " x", .out = "t=" ++ M ++ " x" },
    .{ .in = "gh" ++ "o_" ++ T.body ++ "\n", .out = M ++ "\n" },
    .{ .in = "gh" ++ "u_" ++ T.body ++ "\n", .out = M ++ "\n" },
    .{ .in = "gh" ++ "r_" ++ T.body ++ "\n", .out = M ++ "\n" },
    .{ .in = "\"" ++ T.ghs_jwt ++ "\"", .out = "\"" ++ M ++ "\"" },
    .{ .in = "\x1b[1m" ++ T.ghp ++ "\x1b[0m", .out = "\x1b[1m" ++ M ++ "\x1b[0m" },
    .{ .in = "\\n" ++ T.ghp ++ "%3D" ++ T.pat ++ ";", .out = "\\n" ++ M ++ "%3D" ++ M ++ ";" },
    .{ .in = "gh" ++ "p_0123456789abcde f", .out = "gh" ++ "p_0123456789abcde f" },
    .{ .in = "gh" ++ "p_0123456789abcde", .out = "gh" ++ "p_0123456789abcde" },
    .{ .in = "gh" ++ "p_0123456789abcdef", .out = M },
    .{ .in = "gh" ++ "x_" ++ T.body, .out = "gh" ++ "x_" ++ T.body },
    .{ .in = "github" ++ "_pat_short github_path", .out = "github" ++ "_pat_short github_path" },
    .{ .in = T.akia ++ "," ++ T.asia ++ "lower", .out = M ++ "," ++ M ++ "lower" },
    .{ .in = "AK" ++ "IAABCDEFGHIJKLMNo AKI", .out = "AK" ++ "IAABCDEFGHIJKLMNo AKI" },
    .{ .in = "k " ++ T.sk ++ ".", .out = "k " ++ M ++ "." },
    .{ .in = "risk-management-of-something", .out = "risk-management-of-something" },
    .{ .in = "%3D" ++ T.sk ++ "!", .out = "%3D" ++ M ++ "!" },
    .{ .in = "sk-short sk-", .out = "sk-short sk-" },
    // Age identities.
    .{ .in = "id=" ++ T.age ++ "\n" ++ T.age_pq ++ "\n", .out = "id=" ++ M ++ "\n" ++ M ++ "\n" },
    .{ .in = "AGE-SECRET-KEY-1QPZRY9X8GF2TVDW x", .out = "AGE-SECRET-KEY-1QPZRY9X8GF2TVDW x" },
    .{ .in = "AGE-SECRET-KEY-PQ-2 AGE-SECRET-KEY-", .out = "AGE-SECRET-KEY-PQ-2 AGE-SECRET-KEY-" },
    // A token that starts inside another one widens what the run accepts.
    .{ .in = T.akia ++ T.ghp ++ " x", .out = M ++ " x" },
    .{ .secrets = &.{"D tail"}, .in = T.ghp ++ " tail " ++ T.ghp, .out = M ++ " " ++ M },

    // Bearer tokens.
    .{ .in = "Authorization: Bearer abc.DEF-12~+/=\r\n", .out = "Authorization: Bearer " ++ M ++ "\r\n" },
    .{ .in = "bEaReR \t 12345678,", .out = "bEaReR \t " ++ M ++ "," },
    .{ .in = "Bearer 1234567 bearer", .out = "Bearer 1234567 bearer" },
    .{ .in = "bebearer bearer 12345678", .out = "bebearer bearer " ++ M },
    .{ .in = "Bearer12345678 Bearer: 12345678", .out = "Bearer12345678 Bearer: 12345678" },
    .{ .in = "Bearer " ++ T.ghp ++ ".x y", .out = "Bearer " ++ M ++ " y" },

    // PEM.
    .{ .in = "a " ++ T.pem("PRIVATE KEY") ++ "\nb", .out = "a " ++ M ++ "\nb" },
    .{ .in = T.pem("OPENSSH PRIVATE KEY") ++ "|" ++ T.pem("PGP PRIVATE KEY BLOCK") ++ "|", .out = M ++ "|" ++ M ++ "|" },
    .{ .in = T.pem("PUBLIC KEY"), .out = T.pem("PUBLIC KEY") },
    .{ .in = T.pem("CERTIFICATE"), .out = T.pem("CERTIFICATE") },
    .{ .in = T.pem("PRIVATE KEY INFO"), .out = T.pem("PRIVATE KEY INFO") },
    .{ .in = "x-----BEGIN RSA PRIVATE KEY-----\nabc -----END CERTIFICATE----- d", .out = "x" ++ M },
    // Another key's END line does not close the block. Its own does.
    .{ .in = "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END EC PRIVATE KEY-----\ndef\n", .out = M },
    .{ .in = "-----BEGIN RSA PRIVATE KEY-----\n" ++ T.pem("PRIVATE KEY") ++ "\n-----END RSA PRIVATE KEY----- x", .out = M ++ " x" },
    .{ .in = "-----BEGIN PRIVATE KEY----", .out = "-----BEGIN PRIVATE KEY----" },
    .{ .in = "------BEGIN PRIVATE KEY-----x", .out = "-" ++ M },
    .{ .in = T.pem(repeat("A", 53) ++ "PRIVATE KEY") ++ ".", .out = M ++ "." },
    .{ .in = "-----BEGIN " ++ repeat("A", 54) ++ "PRIVATE KEY-----.", .out = "-----BEGIN " ++ repeat("A", 54) ++ "PRIVATE KEY-----." },
    .{ .secrets = &.{"-----\ntail"}, .in = T.pem("PRIVATE KEY") ++ "\ntail.", .out = M ++ "." },
};

/// Unbuffered sink with optional short writes and failures.
const Sink = struct {
    writer: Io.Writer = .{ .vtable = &.{ .drain = drain, .flush = flush }, .buffer = &.{} },
    buf: []u8 = &.{},
    len: usize = 0,
    /// Most bytes accepted by one call.
    max: usize = std.math.maxInt(usize),
    /// Bytes accepted before every call fails.
    budget: usize = std.math.maxInt(usize),
    fail_flush: bool = false,
    failed: bool = false,
    calls_after_failure: usize = 0,
    flushes: usize = 0,

    fn enter(s: *Sink) void {
        if (s.failed) s.calls_after_failure += 1;
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const s: *Sink = @alignCast(@fieldParentPtr("writer", w));
        s.enter();
        const bytes = for (data, 0..) |d, i| {
            if (d.len > 0 and (i + 1 < data.len or splat > 0)) break d;
        } else return 0;
        const n = @min(bytes.len, s.max, s.budget);
        if (n == 0) {
            s.failed = true;
            return error.WriteFailed;
        }
        @memcpy(s.buf[s.len..][0..n], bytes[0..n]);
        s.len += n;
        s.budget -= n;
        return n;
    }

    fn flush(w: *Io.Writer) Io.Writer.Error!void {
        const s: *Sink = @alignCast(@fieldParentPtr("writer", w));
        s.enter();
        if (s.fail_flush) {
            s.failed = true;
            return error.WriteFailed;
        }
        s.flushes += 1;
    }
};

var test_workspace: [4096]u8 = undefined;
var test_output: [4096]u8 = undefined;

fn expectSplit(c: Case, ws: []u8, parts: []const []const u8, flush_between: bool) !void {
    var out: Io.Writer = .fixed(&test_output);
    var r: Redactor = try .init(&out, ws, c.secrets);
    defer r.deinit();
    for (parts) |part| {
        try r.writer.writeAll(part);
        if (flush_between) {
            try r.writer.flush();
            try testing.expect(wipe.isAllZero(ws[r.writer.end..]));
        }
    }
    try r.finish();
    try testing.expectEqualStrings(c.out, out.buffered());
    try testing.expect(wipe.isAllZero(ws));
}

test "redact: corpus output is the same for every split, flush and workspace size" {
    for (&corpus) |c| {
        const minimum = workspaceLen(c.secrets);
        for ([_]usize{ minimum, minimum + 1, test_workspace.len }) |len| {
            const ws = test_workspace[0..len];
            @memset(ws, 0);
            for (0..c.in.len + 1) |split| {
                const parts = [_][]const u8{ c.in[0..split], c.in[split..] };
                try expectSplit(c, ws, &parts, false);
                try expectSplit(c, ws, &parts, true);
            }
            var bytes: [512][]const u8 = undefined;
            for (0..c.in.len) |i| bytes[i] = c.in[i..][0..1];
            try expectSplit(c, ws, bytes[0..c.in.len], false);
            try expectSplit(c, ws, bytes[0..c.in.len], true);
        }
    }
}

/// Marks every occurrence of every secret in the whole input, then writes the result.
fn oracle(input: []const u8, secrets: []const []const u8, out: *Io.Writer) !void {
    var mask: [512]bool = @splat(false);
    for (secrets) |secret| {
        if (secret.len == 0) continue;
        for (0..input.len) |i| {
            const whole = std.mem.startsWith(u8, input[i..], secret);
            const cut = input.len - i >= 8 and std.mem.startsWith(u8, secret, input[i..]);
            if (whole or cut) @memset(mask[i..@min(i + secret.len, input.len)], true);
        }
    }
    for (input, 0..) |c, i| {
        if (!mask[i]) {
            try out.writeByte(c);
        } else if (i == 0 or !mask[i - 1]) {
            try out.writeAll("[REDACTED]");
        }
    }
}

/// Writes `input` in random pieces, some followed by a flush.
fn writeRandomly(random: std.Random, w: *Io.Writer, input: []const u8) !void {
    var rest = input;
    while (rest.len > 0) {
        const n = 1 + random.uintLessThan(usize, @min(rest.len, 40));
        try w.writeAll(rest[0..n]);
        rest = rest[n..];
        if (random.uintLessThan(u8, 4) == 0) try w.flush();
    }
}

test "redact: exact secrets match a whole-buffer oracle on random input" {
    var prng: std.Random.DefaultPrng = .init(0x5ec2e7);
    const random = prng.random();
    for (0..20_000) |_| {
        const letters = 2 + random.uintLessThan(u8, 2);
        var storage: [4][20]u8 = undefined;
        var secrets: [4][]const u8 = undefined;
        const count = 1 + random.uintLessThan(usize, 4);
        for (storage[0..count], secrets[0..count]) |*s, *secret| {
            for (s) |*c| c.* = 'v' + random.uintLessThan(u8, letters);
            const max: usize = if (random.boolean()) 5 else 20;
            secret.* = s[0..random.uintAtMost(usize, max)];
        }
        var input: [400]u8 = undefined;
        const input_len = random.uintAtMost(usize, input.len);
        for (&input) |*c| c.* = 'v' + random.uintLessThan(u8, letters);
        // Long secrets hardly ever occur by chance.
        for (0..4) |_| {
            const s = secrets[random.uintLessThan(usize, count)];
            const at = random.uintLessThan(usize, input.len - s.len);
            @memcpy(input[at..][0..s.len], s);
        }

        var want_buf: [4096]u8 = undefined;
        var want: Io.Writer = .fixed(&want_buf);
        try oracle(input[0..input_len], secrets[0..count], &want);

        var got: Io.Writer = .fixed(&test_output);
        const ws_len = workspaceLen(secrets[0..count]) + random.uintLessThan(usize, 100);
        var r: Redactor = try .init(&got, test_workspace[0..ws_len], secrets[0..count]);
        defer r.deinit();
        try writeRandomly(random, &r.writer, input[0..input_len]);
        try r.finish();
        try testing.expectEqualStrings(want.buffered(), got.buffered());
    }
}

test "redact: random mixes of every pattern do not depend on write boundaries" {
    const secrets = [_][]const u8{ "Zebra", "bra 12", "-----E", "_pat" };
    const pieces = [_][]const u8{
        T.ghp,        T.ghs_jwt,     T.pat,                           T.akia,
        T.sk,         "gh" ++ "p_",  "sk-",                           "AKIA",
        T.age,        T.age_pq,      "AGE-SECRET-KEY-",               "PQ-1",
        "Bearer ",    "bearer\t",    "-----BEGIN RSA PRIVATE KEY",    "-----",
        "-----END ",  "PRIVATE KEY", "-----END RSA PRIVATE KEY-----", "Zebra",
        "Zeb",        "bra 123",     " ",                             "\n",
        "0123456789", "x",           "words-with-dashes",             "=.~",
    };
    var prng: std.Random.DefaultPrng = .init(0xb0a7);
    const random = prng.random();
    for (0..10_000) |_| {
        var input_buf: [1024]u8 = undefined;
        var input: Io.Writer = .fixed(&input_buf);
        for (0..random.uintAtMost(usize, 16)) |_| {
            const piece = pieces[random.uintLessThan(usize, pieces.len)];
            const start = if (random.uintLessThan(u8, 4) == 0) random.uintLessThan(usize, piece.len) else 0;
            try input.writeAll(piece[start..]);
        }

        // With a workspace larger than the input, one pump at the end decides everything.
        var want_buf: [4096]u8 = undefined;
        var want: Io.Writer = .fixed(&want_buf);
        try layer(&want, &test_workspace, &secrets, input.buffered(), writeBody);

        var got: Io.Writer = .fixed(&test_output);
        var r: Redactor = try .init(&got, test_workspace[0..workspaceLen(&secrets)], &secrets);
        defer r.deinit();
        try writeRandomly(random, &r.writer, input.buffered());
        try r.finish();
        try testing.expectEqualStrings(want.buffered(), got.buffered());
    }
}

fn writeBody(bytes: []const u8, w: *Io.Writer) !void {
    try w.writeAll(bytes);
}

/// Compares a stream with `expected` repeated, without storing it.
const RepeatSink = struct {
    writer: Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
    expected: []const u8,
    pos: usize = 0,
    repeats: usize = 0,

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const s: *RepeatSink = @alignCast(@fieldParentPtr("writer", w));
        std.debug.assert(splat == 1);
        var total: usize = 0;
        for (data) |bytes| {
            var rest = bytes;
            while (rest.len > 0) {
                const n = @min(rest.len, s.expected.len - s.pos);
                if (!std.mem.eql(u8, rest[0..n], s.expected[s.pos..][0..n])) return error.WriteFailed;
                rest = rest[n..];
                s.pos += n;
                if (s.pos == s.expected.len) {
                    s.pos = 0;
                    s.repeats += 1;
                }
            }
            total += bytes.len;
        }
        return total;
    }
};

test "redact: streams megabytes through a minimum workspace" {
    const secrets = [_][]const u8{"correct horse battery staple"};
    const line = "2026-01-02 info user=7 pass=correct horse battery staple key=" ++ T.ghp ++ " correct horse done\n";
    var sink: RepeatSink = .{
        .expected = "2026-01-02 info user=7 pass=" ++ M ++ " key=" ++ M ++ " correct horse done\n",
    };
    var ws: [workspaceLen(&secrets)]u8 = undefined;
    const lines = 3 * 1024 * 1024 / line.len;
    {
        var r: Redactor = try .init(&sink.writer, &ws, &secrets);
        defer r.deinit();
        for (0..lines) |_| try r.writer.writeAll(line);
        try r.finish();
    }
    try testing.expectEqual(lines, sink.repeats);
    try testing.expectEqual(0, sink.pos);
}

test "redact: a token of any length becomes one marker" {
    var out: Io.Writer = .fixed(&test_output);
    var r: Redactor = try .init(&out, test_workspace[0..workspaceLen(&.{})], &.{});
    defer r.deinit();
    try r.writer.writeAll("a " ++ T.ghp);
    try r.writer.splatByteAll('Q', 1024 * 1024);
    try r.writer.writeAll(" b");
    try r.finish();
    try testing.expectEqualStrings("a " ++ M ++ " b", out.buffered());
}

test "redact: splat writes and print go through the window" {
    var out: Io.Writer = .fixed(&test_output);
    var r: Redactor = try .init(&out, test_workspace[0..workspaceLen(&.{})], &.{ "ababab", "zz" });
    defer r.deinit();
    try r.writer.splatByteAll('-', 500);
    var parts = [_][]const u8{ "<", "ab" };
    try r.writer.writeSplatAll(&parts, 400);
    try r.writer.print("> {d} {s}{s} {s:>5}", .{ 42, "z", "z", "end" });
    try r.finish();
    try testing.expectEqualStrings(repeat("-", 500) ++ "<" ++ M ++ "> 42 " ++ M ++ "   end", out.buffered());
}

test "redact: streamRemaining from a reader" {
    const input = repeat("filler text ", 60) ++ T.pem("PRIVATE KEY") ++ " pw=hunter2 end";
    var reader: Io.Reader = .fixed(input);
    var chunk: [7]u8 = undefined;
    var limited = reader.limited(.limited(input.len), &chunk);
    var out: Io.Writer = .fixed(&test_output);
    var r: Redactor = try .init(&out, test_workspace[0..workspaceLen(&.{})], &.{"hunter2"});
    defer r.deinit();
    try testing.expectEqual(input.len, try limited.interface.streamRemaining(&r.writer));
    try r.finish();
    try testing.expectEqualStrings(repeat("filler text ", 60) ++ M ++ " pw=" ++ M ++ " end", out.buffered());
}

test "redact: rebase keeps the preserved bytes and fails when they cannot fit" {
    var out: Io.Writer = .fixed(&test_output);
    const len = comptime workspaceLen(&.{});
    var ws: [len]u8 = undefined;
    var r: Redactor = try .init(&out, &ws, &.{});
    defer r.deinit();
    try r.writer.writeAll(repeat(".", len - 4) ++ "keep");
    const dest = try r.writer.writableSliceGreedyPreserve(4, 100);
    try testing.expect(dest.len >= 100);
    try testing.expectEqualStrings("keep", r.writer.buffered());
    try testing.expectError(error.WriteFailed, r.writer.writableSliceGreedyPreserve(4, len));
    try r.finish();
    try testing.expectEqualStrings(repeat(".", len - 4) ++ "keep", out.buffered());
}

test "redact: rebase decides nothing from preserved bytes the caller can still change" {
    var out: Io.Writer = .fixed(&test_output);
    const len = comptime workspaceLen(&.{});
    var ws: [len]u8 = undefined;
    var r: Redactor = try .init(&out, &ws, &.{"hunter2"});
    defer r.deinit();
    try r.writer.writeAll(repeat(".", len - 7) ++ "hunterX");
    _ = try r.writer.writableSliceGreedyPreserve(1, 10);
    try testing.expectEqualStrings("hunterX", r.writer.buffered());
    r.writer.buffered()[6] = '2';
    try r.finish();
    try testing.expectEqualStrings(repeat(".", len - 7) ++ M, out.buffered());
}

test "redact: flush forwards decided bytes and holds only the ambiguous tail" {
    var sink: Sink = .{ .buf = &test_output };
    var ws: [workspaceLen(&.{"hunter2"})]u8 = @splat(0);
    var r: Redactor = try .init(&sink.writer, &ws, &.{"hunter2"});
    defer r.deinit();
    try r.writer.writeAll("one hunter2 two hunt");
    try r.writer.flush();
    try testing.expectEqualStrings("one " ++ M ++ " two ", sink.buf[0..sink.len]);
    try testing.expectEqual(1, sink.flushes);
    try testing.expectEqualStrings("hunt", r.writer.buffered());
    try testing.expect(wipe.isAllZero(ws[4..]));
    try r.writer.flush();
    try testing.expectEqualStrings("hunt", r.writer.buffered());
    try r.writer.writeAll("er2");
    try r.writer.flush();
    try testing.expectEqualStrings("one " ++ M ++ " two " ++ M, sink.buf[0..sink.len]);
    try testing.expect(wipe.isAllZero(&ws));
}

test "redact: vacated window bytes are wiped after every pump" {
    var out: Io.Writer = .fixed(&test_output);
    var ws: [workspaceLen(&.{})]u8 = @splat(0);
    var r: Redactor = try .init(&out, &ws, &.{"hunter2"});
    defer r.deinit();
    for (0..100) |_| {
        try r.writer.writeAll("x hunter2 " ++ T.ghp ++ " gh");
        try r.writer.flush();
        try testing.expectEqualStrings("gh", r.writer.buffered());
        try testing.expect(wipe.isAllZero(ws[2..]));
    }
}

test "redact: the label of a PEM block is wiped when the block closes" {
    var out: Io.Writer = .fixed(&test_output);
    var r: Redactor = try .init(&out, &test_workspace, &.{"SENSITIVE"});
    defer r.deinit();
    try r.writer.writeAll(T.pem("SENSITIVE PRIVATE KEY")[0..60]);
    try r.writer.flush();
    try testing.expectEqualStrings("SENSITIVE PRIVATE KEY", r.state.pem_label[0..r.state.pem_label_len]);
    try r.writer.writeAll(T.pem("SENSITIVE PRIVATE KEY")[60..]);
    try r.writer.flush();
    try testing.expect(wipe.isAllZero(&r.state.pem_label));
    try testing.expectEqual(0, r.state.pem_label_len);
    try testing.expectEqualStrings(M, out.buffered());
}

test "redact: the retained state is wiped on finish, deinit and failure" {
    const End = enum { finish, deinit, failure };
    for ([_]End{ .finish, .deinit, .failure }) |end| {
        var sink: Sink = .{ .buf = &test_output };
        var ws: [workspaceLen(&.{})]u8 = undefined;
        var r: Redactor = try .init(&sink.writer, &ws, &.{ "hunter2", "swordfish" });
        defer r.deinit();
        try r.writer.writeAll("-----BEGIN SENSITIVE PRIVATE KEY-----body");
        try r.writer.flush();
        // All of this has to be gone below.
        try testing.expect(r.state.first.isSet('h') and r.state.first.isSet('s'));
        try testing.expectEqualStrings("SENSITIVE PRIVATE KEY", r.state.pem_label[0..r.state.pem_label_len]);
        try testing.expectEqual('y', r.state.prev);

        switch (end) {
            .finish => try r.finish(),
            .deinit => r.deinit(),
            .failure => {
                sink.fail_flush = true;
                try testing.expectError(error.WriteFailed, r.writer.flush());
            },
        }
        try testing.expect(wipe.isAllZero(std.mem.asBytes(&r.state)));
    }
}

test "redact: deinit without finish wipes and writes nothing more" {
    var sink: Sink = .{ .buf = &test_output };
    var ws: [workspaceLen(&.{})]u8 = @splat(0xaa);
    var r: Redactor = try .init(&sink.writer, &ws, &.{"hunter2"});
    try r.writer.writeAll("visible hunt");
    r.deinit();
    try testing.expectEqual(0, sink.len);
    try testing.expectEqual(0, sink.flushes);
    try testing.expect(wipe.isAllZero(&ws));
    try testing.expectError(error.WriteFailed, r.writer.writeByte('x'));
    try testing.expectError(error.WriteFailed, r.finish());
    try testing.expectEqual(0, sink.len);
}

test "redact: finish closes the writer and can be repeated" {
    var sink: Sink = .{ .buf = &test_output };
    var ws: [workspaceLen(&.{})]u8 = undefined;
    var r: Redactor = try .init(&sink.writer, &ws, &.{"hunter2"});
    try r.writer.writeAll("a hunt");
    try r.finish();
    try r.finish();
    try r.writer.flush();
    try testing.expectError(error.WriteFailed, r.writer.writeAll("late"));
    try testing.expectEqual(1, sink.flushes);
    try testing.expectEqualStrings("a hunt", sink.buf[0..sink.len]);
    // The caller may reuse the workspace once the stream is finished.
    @memset(&ws, 0x55);
    r.deinit();
    try testing.expectEqual(0x55, ws[0]);
}

test "redact: a sink that takes a few bytes at a time gets everything" {
    for (&corpus) |c| {
        for ([_]usize{ 1, 3 }) |max| {
            var sink: Sink = .{ .buf = &test_output, .max = max };
            try layer(&sink.writer, test_workspace[0..workspaceLen(c.secrets)], c.secrets, c.in, writeBody);
            try testing.expectEqualStrings(c.out, sink.buf[0..sink.len]);
        }
    }
}

test "redact: a failed sink wipes the workspace and stays failed" {
    const secrets = [_][]const u8{"hunter2"};
    const input = repeat("text hunter2 ", 20) ++ T.ghp ++ " hunt";
    const expected = repeat("text " ++ M ++ " ", 20) ++ M ++ " hunt";
    var ws: [workspaceLen(&secrets)]u8 = undefined;
    for (0..expected.len + 1) |budget| {
        for ([_]usize{ 1, 13, input.len }) |chunk| {
            for ([_]bool{ false, true }) |flushing| {
                @memset(&ws, 0xaa);
                var sink: Sink = .{ .buf = &test_output, .budget = budget, .fail_flush = budget == expected.len };
                var r: Redactor = try .init(&sink.writer, &ws, &secrets);
                defer r.deinit();
                const result = blk: {
                    var pieces = std.mem.window(u8, input, chunk, chunk);
                    while (pieces.next()) |piece| {
                        r.writer.writeAll(piece) catch |err| break :blk err;
                        if (flushing) r.writer.flush() catch |err| break :blk err;
                    }
                    break :blk r.finish();
                };
                try testing.expectError(error.WriteFailed, result);
                try testing.expect(wipe.isAllZero(&ws));
                try testing.expectError(error.WriteFailed, r.writer.writeAll("hunter2"));
                try testing.expectError(error.WriteFailed, r.writer.writeByte('x'));
                try testing.expectError(error.WriteFailed, r.writer.writableSliceGreedy(1));
                try testing.expectError(error.WriteFailed, r.writer.flush());
                try testing.expectError(error.WriteFailed, r.finish());
                try testing.expectEqual(0, sink.calls_after_failure);
                try testing.expect(std.mem.startsWith(u8, expected, sink.buf[0..sink.len]));
                try testing.expect(wipe.isAllZero(&ws));
            }
        }
    }
}

test "redact: nested layers each remove their own secrets" {
    const Inner = struct {
        fn outer(ws: []u8, w: *Io.Writer) !void {
            try w.writeAll("outer-pw inner-pw ");
            try layer(w, ws, &.{"inner-pw"}, {}, inner);
            try w.writeAll(" inner-pw out");
        }
        fn inner(_: void, w: *Io.Writer) !void {
            try w.writeAll("[outer-pw inner-pw ou");
            try w.flush();
            try w.writeAll("ter-pw]");
        }
    };
    var out: Io.Writer = .fixed(&test_output);
    const half = test_workspace.len / 2;
    try layer(&out, test_workspace[0..half], &.{"outer-pw"}, @as([]u8, test_workspace[half..]), Inner.outer);
    try testing.expectEqualStrings(M ++ " inner-pw [" ++ M ++ " " ++ M ++ " " ++ M ++ "] inner-pw out", out.buffered());
}

test "redact: layer forwards what a failing body wrote and returns its error" {
    const Body = struct {
        fn run(_: void, w: *Io.Writer) !void {
            try w.writeAll("failed with hunter2 near hunt");
            return error.Boom;
        }
    };
    var ws: [workspaceLen(&.{})]u8 = undefined;
    var sink: Sink = .{ .buf = &test_output };
    try testing.expectError(error.Boom, layer(&sink.writer, &ws, &.{"hunter2"}, {}, Body.run));
    try testing.expectEqualStrings("failed with " ++ M ++ " near hunt", sink.buf[0..sink.len]);
    try testing.expect(wipe.isAllZero(&ws));

    var broken: Sink = .{ .buf = &test_output, .budget = 3 };
    try testing.expectError(error.Boom, layer(&broken.writer, &ws, &.{"hunter2"}, {}, Body.run));
    broken = .{ .buf = &test_output, .budget = 3 };
    try testing.expectError(error.WriteFailed, layer(&broken.writer, &ws, &.{}, "long enough", writeBody));
    try testing.expect(wipe.isAllZero(&ws));
}

test "redact: a difference at any offset of any length is seen" {
    var a: [40]u8 = undefined;
    for (&a, 0..) |*c, i| c.* = @intCast(i);
    for (0..a.len + 1) |len| {
        var b = a;
        try testing.expect(equal(a[0..len], b[0..len]));
        for (0..len) |i| {
            for (0..8) |bit| {
                b[i] ^= @as(u8, 1) << @intCast(bit);
                try testing.expect(!equal(a[0..len], b[0..len]));
                b[i] = a[i];
            }
        }
    }
}

test "redact: more secrets than the index can address" {
    var storage: [600][4]u8 = undefined;
    var secrets: [600][]const u8 = undefined;
    for (&storage, &secrets, 0..) |*s, *secret, i| {
        secret.* = try std.fmt.bufPrint(s, "{c}{d:0>3}", .{ @as(u8, if (i % 300 < 299) 'k' else 'z'), i });
    }
    for ([_]usize{ 1, 254, 255, 256, 257, 300, 600 }) |count| {
        for (secrets[0..count]) |secret| {
            var out: Io.Writer = .fixed(&test_output);
            try layer(&out, &test_workspace, secrets[0..count], secret, writeBody);
            try testing.expectEqualStrings(M, out.buffered());
        }
    }
}

test "redact: workspace size is checked against the longest secret" {
    var out: Io.Writer = .fixed(&test_output);
    try testing.expectEqual(2 * PATTERN_WINDOW, workspaceLen(&.{}));
    try testing.expectEqual(2 * PATTERN_WINDOW, workspaceLen(&.{ "", "short" }));
    try testing.expectEqual(2 * long_secret.len, workspaceLen(&.{ "a", long_secret, "b" }));
    const need = workspaceLen(&.{long_secret});
    try testing.expectError(error.WorkspaceTooSmall, Redactor.init(&out, test_workspace[0 .. need - 1], &.{long_secret}));
    try testing.expectError(error.WorkspaceTooSmall, layer(&out, &.{}, &.{}, "x", writeBody));
    var r: Redactor = try .init(&out, test_workspace[0..need], &.{long_secret});
    r.deinit();
}
