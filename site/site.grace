// site/site.grace — Static Companion Asset Builder for the Official Grace Website
//
// All website routes — Home, Docs, Standard Library API (from
// `grace doc --format md`), Benchmarks, and Spec — are rendered inside ONE unified
// `std.ui` app (`site/app.grace`) and prerendered to static HTML by `grace web build site`.
//
// This companion script emits the supplementary non-UI static assets:
//   - `bench-stdlib.png` & `bench-ichor.png` shareable benchmark posters
//   - `sitemap.xml`, `llms.txt`, and `404.html`

use std.fs
use std.str
use std.sys
use content

fn build_404_html() -> str {
    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"theme-color\" content=\"#050505\"><link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\"><link rel=\"preconnect\" href=\"https://fonts.googleapis.com\"><link rel=\"preconnect\" href=\"https://fonts.gstatic.com\" crossorigin><link rel=\"stylesheet\" href=\"https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;900&family=JetBrains+Mono:wght@600;700&display=swap\"><title>404 · Grace</title><style>*{box-sizing:border-box;margin:0;padding:0}html,body{min-height:100vh;background:#050505;color:#f5f3ee;font-family:'Inter','Helvetica Neue',-apple-system,sans-serif;-webkit-font-smoothing:antialiased}.wrap{max-width:1380px;margin:0 auto;padding:clamp(72px,12vh,140px) clamp(20px,4vw,56px)}h1{font-size:clamp(5.5rem,22vw,17rem);font-weight:900;line-height:.82;letter-spacing:-.065em;margin-bottom:32px}h1 span{color:#ff3b1f}p{font-size:clamp(1.35rem,2.5vw,2rem);color:#d4d1c9;margin-bottom:36px;letter-spacing:-.02em}a{display:inline-block;padding:16px 28px;background:#f5f3ee;color:#050505;text-decoration:none;font-family:'JetBrains Mono',monospace;font-size:15px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;transition:background .15s}a:hover{background:#ff3b1f;color:#050505}</style></head><body><main class=\"wrap\"><h1>404<span>.</span></h1><p>Nothing here. Return to the Grace std.ui web app.</p><a href=\"/\">Return to Grace</a></main></body></html>\n"
}

pub fn main() -> i64 with fs.Read + fs.Write {
    var out_dir: str = "site/dist"
    if sys.has_env("GRACE_WEB_OUT") {
        let env_out = sys.env("GRACE_WEB_OUT")
        if str.len(env_out) > 0 { out_dir = env_out }
    }
    let _ = fs.mkdir_all(out_dir)

    // Benchmark posters & 404 fallback
    assert fs.write_text(fs.path_join(out_dir, "404.html"), build_404_html())
    let _ = fs.copy_file("bench/grace_vs_rust.png", fs.path_join(out_dir, "bench-rust.png"))
    let _ = fs.copy_file("bench/grace_vs_rust_stdlib.png", fs.path_join(out_dir, "bench-rust-stdlib.png"))
    let _ = fs.copy_file("bench/grace_vs_blood.png", fs.path_join(out_dir, "bench-blood.png"))
    let _ = fs.copy_file("bench/grace_vs_blood_stdlib.png", fs.path_join(out_dir, "bench-stdlib.png"))
    let _ = fs.copy_file("bench/grace_vs_ichor.png", fs.path_join(out_dir, "bench-ichor.png"))

    // Use the same published routes as the application.
    var sitemap = StringBuilder.with_capacity(4096)
    sitemap.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">")
    sitemap.push_str("<url><loc>https://grace.egoist.dev/</loc></url>")
    for i in 0..content.DOC_COUNT {
        sitemap.push_str("<url><loc>https://grace.egoist.dev")
        sitemap.push_str(content.doc_path(i))
        sitemap.push_str("</loc></url>")
    }
    sitemap.push_str("<url><loc>https://grace.egoist.dev/std</loc></url>")
    for i in 0..content.STD_COUNT {
        sitemap.push_str("<url><loc>https://grace.egoist.dev/std/")
        sitemap.push_str(content.std_slug(i))
        sitemap.push_str("</loc></url>")
    }
    sitemap.push_str("<url><loc>https://grace.egoist.dev/vs-ichor</loc></url>")
    sitemap.push_str("<url><loc>https://grace.egoist.dev/vs-kampfer</loc></url>")
    sitemap.push_str("<url><loc>https://grace.egoist.dev/spec</loc></url>")
    sitemap.push_str("<url><loc>https://grace.egoist.dev/spec/grammar</loc></url>")
    sitemap.push_str("<url><loc>https://grace.egoist.dev/spec/stdlib</loc></url>")
    sitemap.push_str("</urlset>\n")
    assert fs.write_text(fs.path_join(out_dir, "sitemap.xml"), sitemap.finish())

    // llms.txt
    let llms = "# Grace\n\n" +
        "A self-hosted systems and web language targeting x86-64, ARM64 and WebAssembly. " +
        "The compiler, native runtime and standard library are written in Grace.\n\n" +
        "- [Getting started](https://grace.egoist.dev/docs)\n" +
        "- [Language tour](https://grace.egoist.dev/docs/tour)\n" +
        "- [AI coding guide](https://grace.egoist.dev/docs/guide-ai)\n" +
        "- [Migrating from Rust and Zig](https://grace.egoist.dev/docs/from-rust-zig)\n" +
        "- [Builds and cross-compilation](https://grace.egoist.dev/docs/guide-build)\n" +
        "- [SQLite and PostgreSQL](https://grace.egoist.dev/docs/guide-databases)\n" +
        "- [Desktop and browser UI](https://grace.egoist.dev/docs/guide-native-ui)\n" +
        "- [API stability and deprecation](https://grace.egoist.dev/docs/api-stability)\n" +
        "- [Standard library API](https://grace.egoist.dev/std)\n" +
        "- [Standard library overview](https://grace.egoist.dev/spec/stdlib)\n" +
        "- [Language grammar](https://grace.egoist.dev/spec/grammar)\n" +
        "- [Source repository](https://github.com/egoist/grace)\n"
    assert fs.write_text(fs.path_join(out_dir, "llms.txt"), llms)

    println(str.concat("  static  ", str.concat(out_dir, " (posters + sitemap + llms.txt + 404.html)")))
    0
}
