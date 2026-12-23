//! 解析读过的文件存成档,脱离磁盘重新解析。

use rbird_conf::{parse, parse_sources, parse_text, Config, ConfigError};
use std::path::{Path, PathBuf};

/// 每个测试一个目录,用完不删(在构建目录里)。
fn dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    std::fs::create_dir_all(d.join("s")).unwrap();
    d
}
fn write(d: &Path, name: &str, text: &str) {
    std::fs::write(d.join(name), text).unwrap();
}
fn ok(r: Result<Config, ConfigError>) -> Config {
    match r {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    }
}
fn err(r: Result<Config, ConfigError>) -> ConfigError {
    match r {
        Ok(_) => panic!("应当出错"),
        Err(e) => e,
    }
}

fn setup(name: &str) -> PathBuf {
    let d = dir(name);
    write(
        &d,
        "bird.conf",
        "protocol device {}\ninclude \"a.conf\";\ninclude \"s/*.conf\";\ninclude \"none*.conf\";\n",
    );
    write(&d, "a.conf", "define A = 5;\n");
    write(&d, "s/1.conf", "protocol static s1 { ipv4; }\n");
    write(
        &d,
        "s/2.conf",
        "protocol static s2 { ipv4 { preference A; }; }\n",
    );
    d
}

#[test]
fn archive_replaces_disk() {
    let d = setup("archive");
    let c = ok(parse(d.join("bird.conf")));
    let s = c.sources.clone();
    let names: Vec<_> = s
        .files
        .iter()
        .filter_map(|f| f.0.strip_prefix(&d).ok()?.to_str())
        .collect();
    assert_eq!(names, ["bird.conf", "a.conf", "s/1.conf", "s/2.conf"]);
    let globs: Vec<_> = s
        .globs
        .iter()
        .filter(|g| g.0.starts_with(&d))
        .map(|g| g.1.len())
        .collect();
    assert_eq!(globs, [2, 0]);
    assert!(s.changed_on_disk().is_empty());

    // 磁盘上改内容、多一个文件、空通配有了结果:都查得出,存档不受影响
    write(&d, "a.conf", "define A = 6;\n");
    write(&d, "s/3.conf", "protocol static s3 { ipv4; }\n");
    write(&d, "none1.conf", "broken\n");
    assert_eq!(
        s.changed_on_disk(),
        [d.join("a.conf"), d.join("s/*.conf"), d.join("none*.conf")]
    );
    let again = ok(parse_sources(&s, Some(&c)));
    assert_eq!(again.protos, c.protos);
    assert_eq!(again.sources, s);
    assert!(parse(d.join("bird.conf")).is_err());
}

#[test]
fn missing_from_archive_is_an_error() {
    let d = setup("missing");
    let full = ok(parse(d.join("bird.conf"))).sources;
    // 文件还在磁盘上,但存档里没有:不得退回去读磁盘
    let mut s = full.clone();
    s.files.retain(|f| f.0 != d.join("a.conf"));
    let e = err(parse_sources(&s, None));
    assert!(e.line == 2 && e.msg.contains("No such file"), "{e}");
    let mut s = full.clone();
    s.globs.clear();
    let e = err(parse_sources(&s, None));
    assert!(
        e.line == 3 && e.msg.contains("Unable to match pattern"),
        "{e}"
    );
    let mut s = full;
    s.files.clear();
    let e = err(parse_sources(&s, None));
    assert!(
        e.msg.starts_with("Unable to open configuration file"),
        "{e}"
    );
}

#[test]
fn errors_have_the_same_position() {
    let d = setup("position");
    let mut s = ok(parse(d.join("bird.conf"))).sources;
    let bad = "\nprotocol static s1 { ipv4; foo; }\n";
    write(&d, "s/1.conf", bad);
    let f = s.files.iter_mut().find(|f| f.0 == d.join("s/1.conf"));
    f.unwrap().1 = bad.as_bytes().into();
    let e = err(parse(d.join("bird.conf")));
    assert_eq!(
        (e.line, &*e.file),
        (2, d.join("s/1.conf").to_str().unwrap())
    );
    assert_eq!(e, err(parse_sources(&s, None)));
}

#[test]
fn text_and_debug() {
    let text = "protocol device {}\ndefine pw = \"Sup3rS3cret\";\n";
    let c = ok(parse_text("mem.conf", text, None));
    assert_eq!(c.sources.main, Path::new("mem.conf"));
    assert_eq!(
        &**c.sources.get(Path::new("mem.conf")).unwrap(),
        text.as_bytes()
    );
    let s = format!("{:?} {c:?}", c.sources);
    assert!(s.contains(&format!("mem.conf ({} B)", text.len())) && !s.contains("Sup3r"));
    ok(parse_sources(&c.sources, None));
}
