// tests/xmod_generic_reflect_tests.grace — Cross-module generic reflection
// (`comptime for f in Type.fields(T)` and `T.fields`) regressions.

use std.str
use std.fs
use std.sys

fn xr_bin() -> str with fs.Read {
    let env_bin = sys.env("GRACE_TEST_BIN")
    if str.len(env_bin) > 0 && fs.is_file(env_bin) { return env_bin }
    if fs.is_file("./build/grace") { return "./build/grace" }
    ""
}

fn xr_write(root: str, name: str, src: str) -> str with fs.Write {
    let p = fs.path_join(root, name)
    assert fs.write_text(p, src)
    p
}

fn xr_run(gbin: str, path: str) -> i64 with fs.Read + fs.Write {
    var argv = StrVec.with_capacity(3)
    argv.push(gbin)
    argv.push("run")
    argv.push(path)
    sys.exec_capture(argv)
}

test "cross-module generic Type.fields(T) and T.fields resolve concrete struct identity" {
    let gbin = xr_bin()
    if str.len(gbin) == 0 { return }
    let dir = fs.make_temp_dir("grace-xmod-refl-")
    assert str.len(dir) > 0
    defer { let _ = fs.remove_all(dir) }

    let _ = xr_write(dir, "package.grace", "Package {\n    name: \"xmodrefl\"\n}\n")
    let _ = xr_write(dir, "models.grace",
        "pub struct Model {\n" +
        "    pub id: i64,\n" +
        "    pub label: str,\n" +
        "    pub score: i64,\n" +
        "}\n")
    let _ = xr_write(dir, "reflib.grace",
        "pub fn sum_i64_fields[T](val: T) -> i64 {\n" +
        "    var total: i64 = 0\n" +
        "    comptime for f in Type.fields(T) {\n" +
        "        comptime if f.type_name == \"i64\" {\n" +
        "            total += val.(f)\n" +
        "        }\n" +
        "    }\n" +
        "    total\n" +
        "}\n" +
        "pub fn field_count[T]() -> i64 {\n" +
        "    var n: i64 = 0\n" +
        "    comptime for _f in T.fields { n += 1 }\n" +
        "    n\n" +
        "}\n")
    let app = xr_write(dir, "main.grace",
        "use models\n" +
        "use models.{Model}\n" +
        "use reflib\n" +
        "use reflib.{sum_i64_fields, field_count}\n" +
        "fn main() -> i64 {\n" +
        "    let m = Model { id: 7, label: \"hi\", score: 100 }\n" +
        "    assert sum_i64_fields[Model](m) == 107\n" +
        "    assert field_count[Model]() == 3\n" +
        "    0\n" +
        "}\n")
    assert xr_run(gbin, app) == 0
}

test "cross-module generic reflection ignores colliding local struct in generic module" {
    let gbin = xr_bin()
    if str.len(gbin) == 0 { return }
    let dir = fs.make_temp_dir("grace-xmod-refl-clash-")
    assert str.len(dir) > 0
    defer { let _ = fs.remove_all(dir) }

    let _ = xr_write(dir, "package.grace", "Package {\n    name: \"xmodclash\"\n}\n")
    let _ = xr_write(dir, "models.grace",
        "pub struct Model { pub id: i64, pub score: i64 }\n")
    // `reflib` has its own unrelated `Model`; the instantiation must still
    // reflect the caller's `models.Model`, never `reflib.Model`.
    let _ = xr_write(dir, "reflib.grace",
        "pub struct Model { pub other: i64 }\n" +
        "pub fn sum_i64_fields[T](val: T) -> i64 {\n" +
        "    var total: i64 = 0\n" +
        "    comptime for f in Type.fields(T) {\n" +
        "        comptime if f.type_name == \"i64\" { total += val.(f) }\n" +
        "    }\n" +
        "    total\n" +
        "}\n" +
        "pub fn field_count[T]() -> i64 {\n" +
        "    var n: i64 = 0\n" +
        "    comptime for _f in T.fields { n += 1 }\n" +
        "    n\n" +
        "}\n")
    let app = xr_write(dir, "main.grace",
        "use models\n" +
        "use models.{Model}\n" +
        "use reflib\n" +
        "use reflib.{sum_i64_fields, field_count}\n" +
        "fn main() -> i64 {\n" +
        "    let m = Model { id: 7, score: 100 }\n" +
        "    assert sum_i64_fields[Model](m) == 107\n" +
        "    assert field_count[Model]() == 2\n" +
        "    0\n" +
        "}\n")
    assert xr_run(gbin, app) == 0
}

test "qualified Type.fields(mod.Struct) resolves through module alias" {
    let gbin = xr_bin()
    if str.len(gbin) == 0 { return }
    let dir = fs.make_temp_dir("grace-xmod-refl-qual-")
    assert str.len(dir) > 0
    defer { let _ = fs.remove_all(dir) }

    let _ = xr_write(dir, "package.grace", "Package {\n    name: \"xmodqual\"\n}\n")
    let _ = xr_write(dir, "models.grace",
        "pub struct Model { pub id: i64, pub label: str }\n")
    let app = xr_write(dir, "main.grace",
        "use models\n" +
        "fn main() -> i64 {\n" +
        "    var n: i64 = 0\n" +
        "    comptime for _f in Type.fields(models.Model) { n += 1 }\n" +
        "    assert n == 2\n" +
        "    0\n" +
        "}\n")
    assert xr_run(gbin, app) == 0
}

test "qualified generic type args in cross-module Vec[Box[mod.Struct]].new() resolve and drop" {
    let gbin = xr_bin()
    if str.len(gbin) == 0 { return }
    let dir = fs.make_temp_dir("grace-xmod-vecdrop-")
    assert str.len(dir) > 0
    defer { let _ = fs.remove_all(dir) }

    let _ = xr_write(dir, "package.grace", "Package {\n    name: \"xmodvecdrop\"\n}\n")
    let _ = xr_write(dir, "models.grace",
        "pub static mut DROPS: i64 = 0\n" +
        "pub struct Item { pub id: i64, pub label: str }\n" +
        "impl Item {\n" +
        "    pub fn __drop(mut self) { DROPS += 1 }\n" +
        "}\n" +
        "pub fn make(id: i64) -> Item { Item { id: id, label: \"hi\" } }\n")
    let _ = xr_write(dir, "box.grace",
        "pub struct Box[T] { pub val: T }\n")
    let app = xr_write(dir, "main.grace",
        "use models\n" +
        "use box\n" +
        "fn main() -> i64 {\n" +
        "    for i in 0..5 {\n" +
        "        var xs = Vec[box.Box[models.Item]].new()\n" +
        "        xs.push(box.Box[models.Item] { val: models.make(i) })\n" +
        "        assert xs[0].val.id == i\n" +
        "    }\n" +
        "    assert models.DROPS == 5\n" +
        "    0\n" +
        "}\n")
    assert xr_run(gbin, app) == 0

    // Fail closed when the alias is not imported in either module.
    let bad = xr_write(dir, "bad.grace",
        "use box\n" +
        "fn main() -> i64 {\n" +
        "    var xs = Vec[box.Box[models.Item]].new()\n" +
        "    0\n" +
        "}\n")
    var argv = StrVec.with_capacity(3)
    argv.push(gbin)
    argv.push("check")
    argv.push(bad)
    assert sys.exec_capture(argv) != 0
    assert str.contains(sys.last_stderr(), "undefined_type")
}
