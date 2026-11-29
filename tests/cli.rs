use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pcap-anon"))
}

fn fixture(name: &str) -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures", name]
        .iter()
        .collect()
}

/// A fresh empty folder for one test, under target/.
fn scratch(name: &str) -> PathBuf {
    let dir: PathBuf = [env!("CARGO_TARGET_TMPDIR"), name].iter().collect();
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&Path]) -> Output {
    bin().args(args).output().unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn new_key_then_key_gives_the_same_output() {
    let d = scratch("keys");
    let (k, a, b) = (d.join("k"), d.join("a.pcap"), d.join("b.pcap"));
    let o = bin()
        .arg("--new-key")
        .arg(&k)
        .arg(fixture("ipv4.pcap"))
        .arg(&a)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("packets"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&k).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let o = bin()
        .arg("--key")
        .arg(&k)
        .arg(fixture("ipv4.pcap"))
        .arg(&b)
        .output()
        .unwrap();
    assert!(o.status.success());
    assert!(!stderr(&o).contains("warning"), "{}", stderr(&o));
    assert_eq!(fs::read(&a).unwrap(), fs::read(&b).unwrap());
    // --new-key never overwrites a key.
    let o = bin()
        .arg("--new-key")
        .arg(&k)
        .arg(fixture("ipv4.pcap"))
        .arg(&b)
        .output()
        .unwrap();
    assert!(!o.status.success());
}

#[test]
fn no_key_says_so() {
    let d = scratch("nokey");
    let o = run(&[&fixture("ipv4.pcap"), &d.join("out.pcap")]);
    assert!(o.status.success());
    assert!(stderr(&o).contains("random key"));
    let o = bin()
        .arg("-q")
        .arg(fixture("ipv4.pcap"))
        .arg(d.join("out2.pcap"))
        .output()
        .unwrap();
    assert!(o.status.success());
    assert_eq!(stderr(&o), "");
}

#[cfg(unix)]
#[test]
fn readable_key_file_warns() {
    use std::os::unix::fs::PermissionsExt;
    let d = scratch("readable");
    let k = d.join("k");
    fs::write(&k, "00".repeat(32)).unwrap();
    fs::set_permissions(&k, fs::Permissions::from_mode(0o644)).unwrap();
    let o = bin()
        .arg("--key")
        .arg(&k)
        .arg(fixture("ipv4.pcap"))
        .arg(d.join("o.pcap"))
        .output()
        .unwrap();
    assert!(o.status.success());
    assert!(stderr(&o).contains("chmod 600"));
}

#[test]
fn bad_key_file_is_refused() {
    let d = scratch("badkey");
    let k = d.join("k");
    fs::write(&k, "not a key").unwrap();
    let o = bin()
        .arg("--key")
        .arg(&k)
        .arg(fixture("ipv4.pcap"))
        .arg(d.join("o.pcap"))
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(!d.join("o.pcap").exists());
}

#[test]
fn refuses_to_overwrite_the_input() {
    let d = scratch("same");
    let f = d.join("in.pcap");
    fs::copy(fixture("ipv4.pcap"), &f).unwrap();
    let o = run(&[&f, &d.join(".").join("in.pcap")]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("overwrite"));
    assert_eq!(
        fs::read(&f).unwrap(),
        fs::read(fixture("ipv4.pcap")).unwrap()
    );
}

#[test]
fn failure_leaves_no_file() {
    let d = scratch("fail");
    let bad = d.join("bad.pcap");
    fs::write(&bad, b"definitely not a capture").unwrap();
    let o = run(&[&bad, &d.join("out.pcap")]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("not a pcap"));
    assert_eq!(
        fs::read_dir(&d).unwrap().count(),
        1,
        "only the input is left"
    );
}

#[test]
fn pipes() {
    let mut child = bin()
        .args(["-q", "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&fs::read(fixture("ipv6.pcap")).unwrap())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(
        &o.stdout[..4],
        &fs::read(fixture("ipv6.pcap")).unwrap()[..4]
    );
    assert!(o.stdout.len() > 1000);
}

#[test]
fn help_and_bad_flags() {
    let o = bin().arg("--help").output().unwrap();
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout).contains("--headers-only"));
    let o = bin().arg("--nope").output().unwrap();
    assert_eq!(o.status.code(), Some(2));
}
