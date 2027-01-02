// Two names of one file: links, junctions and, on Windows, short names and extended paths.
use std.fs
use std.str
use std.sys

fn run(a: str, b: str, c: str, d: str, e: str) -> bool {
    var v = StrVec.new()
    for s in [a, b, c, d, e] { if str.len(s) > 0 { v.push(s) } }
    sys.exec_capture(v) == 0
}

fn win() -> bool { str.eq(sys.os(), "windows") }

fn win_mklink(flag: str, at: str, target: str) -> bool {
    let win_at = str.replace_all(at, "/", "\\")
    let win_target = str.replace_all(target, "/", "\\")
    var argv = StrVec.new()
    argv.push("cmd")
    argv.push("/c")
    argv.push("mklink")
    if str.len(flag) > 0 { argv.push(flag) }
    argv.push(win_at)
    argv.push(win_target)
    sys.exec_capture(argv) == 0
}

test "file_id and link_count see through names" {
    let dir = fs.make_temp_dir("grace_ident_")
    defer { let _ = fs.remove_all(dir) }
    let a = fs.path_join(dir, "a.txt")
    let b = fs.path_join(dir, "b.txt")
    let _ = fs.write_text(a, "a"); let _ = fs.write_text(b, "a")
    let id = fs.file_id(a)
    assert(str.len(id) > 2 && str.eq(id, fs.file_id(a)) && !str.eq(id, fs.file_id(b)))
    assert(fs.link_count(a) == 1)
    assert(str.len(fs.file_id(fs.path_join(dir, "none"))) == 0 && fs.link_count(fs.path_join(dir, "none")) == 0)
    assert(str.len(fs.file_id(dir)) > 2 && !str.eq(fs.file_id(dir), id))
    let hard = fs.path_join(dir, "hard.txt")
    let made = if win() { win_mklink("/H", hard, a) } else { run("ln", a, hard, "", "") }
    assert(made && str.eq(fs.file_id(hard), id) && fs.link_count(a) == 2)
}

test "abs_path resolves directory links, also for files that do not exist yet" {
    let dir = fs.abs_path(fs.make_temp_dir("grace_ident_"))
    defer { let _ = fs.remove_all(dir) }
    let real = fs.path_join(dir, "a_real_directory")
    let link = fs.path_join(dir, "link")
    assert(fs.mkdir_all(real))
    let _ = fs.write_text(fs.path_join(real, "f.txt"), "x")
    assert(if win() { win_mklink("/J", link, real) } else { run("ln", "-s", real, link, "") })
    assert(str.eq(fs.abs_path(fs.path_join(link, "f.txt")), fs.path_join(real, "f.txt")))
    assert(str.eq(fs.realpath(link), real))
    assert(str.eq(fs.abs_path(fs.path_join(link, "new.txt")), fs.path_join(real, "new.txt")))
    assert(str.eq(fs.file_id(link), fs.file_id(real)))
    if win() {
        assert(str.eq(fs.abs_path("\\\\?\\" + link + "\\f.txt"), fs.path_join(real, "f.txt")))
        assert(str.eq(str.to_lower(fs.abs_path(str.to_upper(link) + "\\F.TXT")), str.to_lower(fs.path_join(real, "f.txt"))))
    }
}

test "abs_path keeps the directory of a missing one-letter name with a stream suffix" {
    let dir = fs.abs_path(fs.make_temp_dir("grace_ident_"))
    defer { let _ = fs.remove_all(dir) }
    let slash = if win() { "\\" } else { "/" }
    // Not `path_join`, which reads `a:` as a drive on Windows
    let stream = dir + slash + "a:s"
    assert(str.eq(fs.abs_path(stream), stream))
    let below = dir + slash + "new" + slash + "a:s"
    assert(str.eq(fs.abs_path(below), below))
    // The file exists, its stream does not
    assert(fs.write_text(fs.path_join(dir, "a"), "x"))
    assert(str.eq(fs.abs_path(stream), stream))
}

fn make_link(target: str, at: str, directory: bool) -> bool with fs.Write {
    if !win() { return fs.symlink(target, at) }
    win_mklink(if directory { "/J" } else { "" }, at, target)
}

test "realpath never answers with a dangling link, so a confined write stays inside" {
    let dir = fs.abs_path(fs.make_temp_dir("grace_ident_"))
    defer { let _ = fs.remove_all(dir) }
    let root = fs.path_join(dir, "root")
    let out = fs.path_join(dir, "out")
    assert(fs.mkdir_all(root) && fs.mkdir_all(out))
    let missing = fs.path_join(out, "new")
    let junction = fs.path_join(root, "j")
    assert(make_link(missing, junction, true))
    let expected = if win() { "" } else { missing }
    assert(str.eq(fs.realpath(junction), expected))
    let below = if win() { "" } else { fs.path_join(missing, "x") }
    assert(str.eq(fs.realpath(fs.path_join(junction, "x")), below))
    let cap = fs.dir(root)
    defer { cap.close() }
    assert(str.len(cap.resolve("j")) == 0 && !cap.write_text("j", "x"))

    // Windows lets only administrators and developer mode create file links
    let file = fs.path_join(root, "f")
    if make_link(missing, file, false) {
        assert(str.eq(fs.realpath(file), expected))
        assert(str.len(cap.resolve("f")) == 0 && !cap.write_text("f", "x"))
        if win() { assert(str.len(fs.realpath(file + ":stream")) == 0) }
    } else {
        assert(win())
    }
    assert(fs.list_dir(out).len() == 0)

    // A link that leads to itself has no answer
    let a = fs.path_join(root, "loop_a")
    let b = fs.path_join(root, "loop_b")
    let moved = fs.path_join(root, "moved")
    // mklink may refuse a target that leads nowhere, so each target exists until both links do
    assert(fs.mkdir_all(a) && fs.mkdir_all(b) && make_link(b, moved, true) && fs.remove(b))
    assert(make_link(a, b, true) && fs.remove(a) && fs.rename(moved, a))
    assert(str.len(fs.realpath(a)) == 0 && str.len(fs.realpath(fs.path_join(a, "x"))) == 0)
    if !win() {
        // The system stops at the missing name before it can see this circle
        let c = fs.path_join(root, "loop_c")
        assert(fs.symlink("none/../loop_c", c) && str.len(fs.realpath(c)) == 0)
    }
}

test "realpath of a chain longer than the system follows is not inside the root" {
    if win() { return }
    let dir = fs.abs_path(fs.make_temp_dir("grace_ident_"))
    defer { let _ = fs.remove_all(dir) }
    let root = fs.path_join(dir, "root")
    assert(fs.mkdir_all(root) && fs.symlink(fs.path_join(dir, "new"), fs.path_join(root, "0")))
    for i in 1..60 {
        assert(fs.symlink(str.from_i64(i - 1), fs.path_join(root, str.from_i64(i))))
        assert(!str.starts_with(fs.realpath(fs.path_join(root, str.from_i64(i))), root))
    }
}

test "remove_all of a directory link keeps what it leads to" {
    let dir = fs.abs_path(fs.make_temp_dir("grace_ident_"))
    defer { let _ = fs.remove_all(dir) }
    let real = fs.path_join(dir, "real")
    let link = fs.path_join(dir, "link")
    assert(fs.mkdir_all(real) && fs.write_text(fs.path_join(real, "f"), "x") && make_link(real, link, true))
    assert(fs.remove_all(link))
    assert(fs.exists(fs.path_join(real, "f")) && fs.list_dir(dir).len() == 1)
    assert(make_link(fs.path_join(dir, "none"), link, true) && fs.remove_all(link))
    assert(fs.list_dir(dir).len() == 1)
}

// Every way three names of a directory can be missing, lead to each other or lead outside. `chase`
// works the answer out from the layout alone.
fn chase(root: str, out: str, layout: Vec[i64], start: i64) -> str {
    var at = start
    for _ in 0..4 {
        let to = layout[at]
        if to == 3 { return fs.path_join(root, str.from_i64(at)) }
        if to >= 4 { return fs.path_join(out, "new") }
        at = to
    }
    str.concat("", "")
}

test "realpath agrees with every layout of three links" {
    if win() { return }
    let dir = fs.abs_path(fs.make_temp_dir("grace_ident_"))
    defer { let _ = fs.remove_all(dir) }
    let out = fs.path_join(dir, "out")
    assert(fs.mkdir_all(out))
    for n in 0..216 {
        let root = fs.path_join(dir, "root" + str.from_i64(n))
        assert(fs.mkdir_all(root))
        var layout = Vec[i64].new()
        layout.push(n % 6)
        layout.push(n / 6 % 6)
        layout.push(n / 36)
        for i in 0..3 {
            let to = layout[i]
            let at = fs.path_join(root, str.from_i64(i))
            if to < 3 { assert(fs.symlink("./" + str.from_i64(to), at)) }
            if to == 4 { assert(fs.symlink("../out/new", at)) }
            if to == 5 { assert(fs.symlink(fs.path_join(out, "new"), at)) }
        }
        for i in 0..3 {
            let path = fs.path_join(root, str.from_i64(i))
            let want = chase(root, out, layout, i)
            let found = fs.realpath(path)
            assert(str.eq(found, want))
            let below = fs.realpath(fs.path_join(path, "x"))
            assert(str.eq(below, if str.len(want) == 0 { "" } else { fs.path_join(want, "x") }))
            // Confine, then write: nothing may appear outside
            if str.starts_with(found, root + "/") {
                assert(fs.write_text(found, "x") && fs.remove(found))
            }
            assert(fs.list_dir(out).len() == 0)
        }
    }
}
