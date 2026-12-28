//! Fails compilation when a pure policy module can reach an operating system API.
//!
//! `build.zig` compiles this file once per guarded module. `policy_source` is the module's real
//! source, and every string in `leaks` is appended to that source in its own check, so a leak
//! control proves the guard rejects that leak in that module. Compiling for freestanding cannot
//! show this alone: naming `std.fs` or `std.Io.net` there is legal until something calls it.
//!
//! A guarded module may import only other guarded modules, so everything a policy module can
//! reach through imports is scanned too.
//!
//! `std` is an allowlist. A new use has to be added below, where a reviewer sees it.
const std = @import("std");
const options = @import("guard_options");

const policy_source = @embedFile("policy_source");

/// Namespaces that reach nothing outside the process, unless the caller hands them an `Io`.
const allowed_namespaces = [_][]const u8{
    "ascii", "base64", "bit_set", "fmt", "math", "mem",
};

/// Namespaces that mix pure code with OS access, so each member is listed.
const allowed_members = [_][2][]const u8{
    .{ "Io", "Reader" },
    .{ "Io", "Writer" },
    .{ "Io", "failing" },
    .{ "Random", "DefaultPrng" },
    .{ "crypto", "aead" },
    .{ "crypto", "auth" },
    .{ "crypto", "ecc" },
    .{ "crypto", "hash" },
    .{ "crypto", "kdf" },
    .{ "crypto", "kem" },
    .{ "crypto", "pwhash" },
    .{ "crypto", "secureZero" },
    .{ "crypto", "sign" },
    .{ "crypto", "timing_safe" },
    .{ "debug", "assert" },
    .{ "hash", "Wyhash" },
    .{ "heap", "FixedBufferAllocator" },
    .{ "json", "Scanner" },
    .{ "meta", "isError" },
    .{ "testing", "Reader" },
    .{ "testing", "allocator" },
    .{ "testing", "expect" },
    .{ "testing", "expectEqual" },
    .{ "testing", "expectEqualSlices" },
    .{ "testing", "expectEqualStrings" },
    .{ "testing", "expectError" },
};

/// Types a module may use only to annotate a value its caller supplies, as in `io: std.Io`.
/// Anywhere else the bare name could become an alias, and `std.Random.IoSource` leads to `Io`.
const annotations = [_][]const u8{ "Io", "Random" };

/// Builtins that reach foreign code, that can name a declaration without spelling it, or that
/// can turn a value such as `io` back into its type.
const forbidden_builtins = [_][]const u8{
    "@FieldType", "@TypeOf",    "@cDefine", "@cImport", "@cInclude",
    "@cUndef",    "@embedFile", "@extern",  "@field",   "@typeInfo",
};

/// The one reviewed use of a forbidden builtin: `containsPointer` in `wipe` inspects the type of
/// the value to wipe. Only these exact tokens pass. The first prong makes the whole switch a
/// bool, so it cannot return a type, but review any change to its other prongs.
const reviewed_module = "wipe";
const reviewed_builtin = "@typeInfo";
const reviewed_rest = [_][]const u8{ "(", "T", ")", ")", "{", ".", "pointer", "=>", "true", "," };

/// Listed namespaces a module may bind to their own name, as in `const Io = std.Io;`.
const bindable = [_][]const u8{ "Io", "testing" };

/// Everything worth stopping at. Other text cannot reach the OS.
const watched_words = [_][]const u8{ "std", "extern", "asm", "@import" } ++ bindable ++ forbidden_builtins;

comptime {
    if (options.leaks.len == 0) {
        _ = Check("");
    } else for (options.leaks) |leak| {
        _ = Check(leak);
    }
}

/// Each instance reports its own compile error, so one compilation can prove several leaks.
fn Check(comptime leak: []const u8) type {
    return struct {
        comptime {
            @setEvalBranchQuota(1_000_000);
            const scan: Scan(policy_source.len + leak.len) = .init(policy_source ++ leak);
            if (scan.firstViolation()) |found| @compileError(std.fmt.comptimePrint(
                "line {d}: pure policy module '{s}' may not use '{s}'",
                .{ scan.lineAt(found.start), options.module, scan.source[found.start..found.end] },
            ));
        }
    };
}

const Span = struct { start: usize, end: usize };

/// Comptime `std.zig.Tokenizer` needs about 100 us per byte, or 15 s for the largest module.
/// Vector compares find the few places that matter, and the tokenizer reads only those.
fn Scan(comptime source_len: usize) type {
    return struct {
        const Self = @This();
        const BLOCK = 4096;
        const BLOCKS = source_len / BLOCK + 1;
        /// Longest `std` path or import the tokenizer reads. A longer one is rejected.
        const MAX_USE = 256;
        const Bits = @Int(.unsigned, BLOCK);
        const Mask = [BLOCKS]Bits;
        /// Each block is read with room for the byte before it and the longest word after it.
        const Block = @Vector(BLOCK + 32, u8);
        const BlockBits = @Int(.unsigned, BLOCK + 32);

        source: *const [source_len:0]u8,
        stops: Mask,
        newlines: Mask,
        /// Bytes that end or escape inside a string, and inside a character literal.
        string_marks: Mask,
        char_marks: Mask,

        fn init(source: *const [source_len:0]u8) Self {
            var self: Self = .{
                .source = source,
                .stops = undefined,
                .newlines = undefined,
                .string_marks = undefined,
                .char_marks = undefined,
            };
            const padded = "\n" ++ source ++ @as([BLOCK + 32]u8, @splat(0));
            for (0..BLOCKS) |i| {
                const block: Block = padded[i * BLOCK ..][0 .. BLOCK + 32].*;
                const strings = equal(block, '"');
                const chars = equal(block, '\'');
                const escapes = equal(block, '\\');
                const slashes = equal(block, '/');
                var stops = strings | chars | escapes | (slashes & slashes >> 1);
                stops |= equal(block, '@') & strings >> 1;

                const names = inRange(block, 'a', 'z') | inRange(block, 'A', 'Z') |
                    inRange(block, '0', '9') | equal(block, '_');
                var letters: [256]?BlockBits = @splat(null);
                for (watched_words) |word| {
                    var match = ~(names >> word.len);
                    // `@` starts a token even right after a keyword, as in `return@import`.
                    if (word[0] != '@') match &= ~(names << 1);
                    for (word, 0..) |byte, offset| {
                        if (letters[byte] == null) letters[byte] = equal(block, byte);
                        match &= letters[byte].? >> offset;
                    }
                    stops |= match;
                }
                // Drop the byte before the block and the bytes after it.
                self.stops[i] = @truncate(stops >> 1);
                self.newlines[i] = @truncate(equal(block, '\n') >> 1);
                self.string_marks[i] = @truncate((strings | escapes) >> 1);
                self.char_marks[i] = @truncate((chars | escapes) >> 1);
            }
            return self;
        }

        fn firstViolation(self: *const Self) ?Span {
            var at: usize = 0;
            while (next(&self.stops, at)) |start| {
                switch (self.source[start]) {
                    // A comment or a multiline string line.
                    '/', '\\' => at = next(&self.newlines, start) orelse return null,
                    '"' => at = literalEnd(&self.string_marks, self.source, start),
                    '\'' => at = literalEnd(&self.char_marks, self.source, start),
                    else => {
                        const end = @min(start + MAX_USE, source_len);
                        const use = checkUse(self.source[start..end] ++ "", self.isAnnotation(start));
                        at = start + use.end;
                        if (!use.allowed) return .{ .start = start, .end = at };
                    },
                }
            }
            return null;
        }

        /// Whether the name at `start` follows a colon on the same line. Looking past the line
        /// could find the colon in a comment.
        fn isAnnotation(self: *const Self, start: usize) bool {
            var at = start;
            while (at > 0 and self.source[at - 1] == ' ') at -= 1;
            return at > 0 and self.source[at - 1] == ':';
        }

        fn lineAt(self: *const Self, offset: usize) usize {
            var line: usize = 1;
            var at: usize = 0;
            while (next(&self.newlines, at)) |newline| : (at = newline + 1) {
                if (newline >= offset) break;
                line += 1;
            }
            return line;
        }

        fn equal(block: Block, byte: u8) BlockBits {
            return @bitCast(block == @as(Block, @splat(byte)));
        }

        fn inRange(block: Block, first: u8, last: u8) BlockBits {
            const above: BlockBits = @bitCast(block >= @as(Block, @splat(first)));
            const below: BlockBits = @bitCast(block <= @as(Block, @splat(last)));
            return above & below;
        }

        fn next(mask: *const Mask, from: usize) ?usize {
            var block = from / BLOCK;
            var skip = from % BLOCK;
            while (block < BLOCKS) : (block += 1) {
                const left = mask[block] >> skip;
                if (left != 0) return block * BLOCK + skip + @ctz(left);
                skip = 0;
            }
            return null;
        }

        fn literalEnd(marks: *const Mask, source: []const u8, start: usize) usize {
            var at = start + 1;
            while (next(marks, at)) |mark| {
                if (source[mark] != '\\') return mark + 1;
                at = mark + 2;
            }
            return source_len;
        }
    };
}

/// `end` covers the tokens read, so a rejected use is quoted as it was written.
const Use = struct { end: usize, allowed: bool };

/// Judges the watched word at the start of `text`.
fn checkUse(text: [:0]const u8, annotation: bool) Use {
    var tokens: std.zig.Tokenizer = .init(text);
    const first = tokens.next();
    const reject: Use = .{ .end = first.loc.end, .allowed = false };
    if (first.tag == .builtin) {
        const builtin = text[0..first.loc.end];
        if (std.mem.eql(u8, builtin, "@import")) {
            return .{ .allowed = readGuardedImport(&tokens), .end = tokens.index };
        }
        if (std.mem.eql(u8, options.module, reviewed_module) and
            std.mem.eql(u8, builtin, reviewed_builtin) and
            readAll(&tokens, &reviewed_rest)) return .{ .end = tokens.index, .allowed = true };
        return reject;
    }
    if (first.tag != .identifier) return reject;

    // `@"std"` names the same declaration as `std`. An escaped name could hide it.
    const quoted = text[0] == '@';
    const name = if (quoted) text[2 .. first.loc.end - 1] else text[0..first.loc.end];
    if (std.mem.indexOfScalar(u8, name, '\\') != null) return reject;
    const is_std = std.mem.eql(u8, name, "std");
    if (!is_std and !contains(&bindable, name)) return .{ .end = first.loc.end, .allowed = true };

    // A bare name may appear only where it is bound to itself, so no alias escapes the scan.
    const binding: []const []const u8 = if (is_std)
        &.{ "=", "@import", "(", "\"std\"", ")", ";" }
    else
        &.{ "=", "std", ".", name, ";" };
    if (readAll(&tokens, binding)) return .{ .end = tokens.index, .allowed = true };

    const namespace = if (is_std) readMember(&tokens) orelse return reject else name;
    if (contains(&allowed_namespaces, namespace)) return .{ .end = tokens.index, .allowed = true };
    for (allowed_members) |pair| {
        if (!std.mem.eql(u8, pair[0], namespace)) continue;
        const member = readMember(&tokens) orelse
            return .{
                .end = tokens.index,
                .allowed = annotation and contains(&annotations, namespace) and endsAnnotation(tokens),
            };
        return .{ .end = tokens.index, .allowed = isListed(namespace, member) };
    }
    return .{ .end = tokens.index, .allowed = false };
}

/// Advances past `expected` only when every token matches.
fn readAll(tokens: *std.zig.Tokenizer, expected: []const []const u8) bool {
    var ahead = tokens.*;
    for (expected) |text| {
        const token = ahead.next();
        if (!std.mem.eql(u8, ahead.buffer[token.loc.start..token.loc.end], text)) return false;
    }
    tokens.* = ahead;
    return true;
}

/// Reads `.name`, or returns null and leaves `tokens` alone.
fn readMember(tokens: *std.zig.Tokenizer) ?[]const u8 {
    var ahead = tokens.*;
    if (ahead.next().tag != .period) return null;
    const name = ahead.next();
    if (name.tag != .identifier) return null;
    tokens.* = ahead;
    return ahead.buffer[name.loc.start..name.loc.end];
}

/// Whether the type of a parameter or field ends here. A member hidden behind a comment longer
/// than `MAX_USE` looks like the end of the text, so that does not count.
fn endsAnnotation(after: std.zig.Tokenizer) bool {
    var tokens = after;
    return switch (tokens.next().tag) {
        .comma, .r_paren => true,
        else => false,
    };
}

/// Accepts `("name.zig")` for a guarded module. Rejects every other file, such as `root.zig`,
/// and named modules such as `builtin`.
fn readGuardedImport(tokens: *std.zig.Tokenizer) bool {
    const open = tokens.next();
    const path = tokens.next();
    const close = tokens.next();
    if (open.tag != .l_paren or path.tag != .string_literal or close.tag != .r_paren) return false;
    const name = tokens.buffer[path.loc.start + 1 .. path.loc.end - 1];
    return std.mem.endsWith(u8, name, ".zig") and
        contains(options.guarded_modules, name[0 .. name.len - ".zig".len]);
}

fn isListed(namespace: []const u8, name: []const u8) bool {
    for (allowed_members) |pair| {
        if (std.mem.eql(u8, pair[0], namespace) and std.mem.eql(u8, pair[1], name)) return true;
    }
    return false;
}

fn contains(list: []const []const u8, item: []const u8) bool {
    for (list) |entry| if (std.mem.eql(u8, entry, item)) return true;
    return false;
}
