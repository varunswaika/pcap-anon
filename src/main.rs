use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use pcap_anon::{Error, Key, Options, Stats, anonymise};

/// Rewrites the IP and MAC addresses in a pcap or pcapng capture so it can be shared.
///
/// IP addresses keep their prefixes (Crypto-PAn). The same key gives the same
/// mapping every time, so keep the key secret. Anything pcap-anon cannot read
/// is cut from the packet, not copied.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Capture to read (pcap or pcapng), or - for standard input.
    input: PathBuf,
    /// Where to write the result, or - for standard output.
    output: PathBuf,
    /// Key file: 64 hex digits or 32 raw bytes. Without a key, a one-off random key is used.
    #[arg(long, value_name = "FILE", conflicts_with = "new_key")]
    key: Option<PathBuf>,
    /// Make a new random key, save it to FILE, and use it.
    #[arg(long, value_name = "FILE")]
    new_key: Option<PathBuf>,
    /// Cut every packet after its headers, dropping all payloads.
    #[arg(long)]
    headers_only: bool,
    /// Leave MAC addresses unchanged.
    #[arg(long)]
    keep_macs: bool,
    /// Print nothing unless something goes wrong.
    #[arg(short, long)]
    quiet: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        // A closed pipe, as in `pcap-anon in.pcap - | head`, is not an error.
        Err(Error::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pcap-anon: {e}");
            ExitCode::FAILURE
        }
    }
}

fn io_err(what: &str, path: &Path, e: io::Error) -> Error {
    Error::Format(format!("{what} {}: {e}", path.display()))
}

fn load_key(args: &Args) -> Result<Key, Error> {
    if let Some(path) = &args.key {
        let bytes = fs::read(path).map_err(|e| io_err("can't read key file", path, e))?;
        warn_if_readable(path);
        return Key::parse(&bytes).ok_or_else(|| {
            Error::Format(format!(
                "{} is not a key: it needs 64 hex digits or 32 raw bytes",
                path.display()
            ))
        });
    }
    let key = Key::random()
        .map_err(|e| Error::Format(format!("can't get random bytes for a key: {e}")))?;
    if let Some(path) = &args.new_key {
        let mut file = new_private(path).map_err(|e| io_err("can't create key file", path, e))?;
        file.write_all(key.to_file().as_bytes())
            .map_err(|e| io_err("can't write key file", path, e))?;
    } else if !args.quiet {
        eprintln!(
            "pcap-anon: no --key given, so a one-off random key was used; use --new-key FILE to keep one"
        );
    }
    Ok(key)
}

#[cfg(unix)]
fn new_private(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn new_private(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(unix)]
fn warn_if_readable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0) {
        eprintln!(
            "pcap-anon: warning: others can read {}; chmod 600 it",
            path.display()
        );
    }
}

#[cfg(not(unix))]
fn warn_if_readable(_: &Path) {}

fn is_dash(p: &Path) -> bool {
    p.as_os_str() == "-"
}

fn run(args: &Args) -> Result<(), Error> {
    if !is_dash(&args.input)
        && !is_dash(&args.output)
        && let (Ok(a), Ok(b)) = (
            fs::canonicalize(&args.input),
            fs::canonicalize(&args.output),
        )
        && a == b
    {
        return Err(Error::Format("the output would overwrite the input".into()));
    }
    let key = load_key(args)?;
    let options = Options {
        headers_only: args.headers_only,
        keep_macs: args.keep_macs,
    };
    let input: Box<dyn Read> = if is_dash(&args.input) {
        Box::new(io::stdin().lock())
    } else {
        Box::new(File::open(&args.input).map_err(|e| io_err("can't open", &args.input, e))?)
    };
    let input = BufReader::with_capacity(1 << 18, input);
    let stats = if is_dash(&args.output) {
        anonymise(
            input,
            BufWriter::with_capacity(1 << 18, io::stdout().lock()),
            &key,
            options,
        )?
    } else {
        write_file(&args.output, |w| anonymise(input, w, &key, options))?
    };
    report(&stats, args);
    Ok(())
}

/// Writes to a temporary file beside `path`, flushes it to disk and renames it
/// into place, so neither a failed run nor a power cut leaves a half-written
/// capture.
fn write_file(
    path: &Path,
    f: impl FnOnce(&mut BufWriter<File>) -> Result<Stats, Error>,
) -> Result<Stats, Error> {
    let name = path
        .file_name()
        .ok_or_else(|| Error::Format(format!("{} is not a file name", path.display())))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".pcap-anon-{}.tmp", std::process::id()));
    let tmp = path.with_file_name(tmp_name);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| io_err("can't create", &tmp, e))?;
    let mut w = BufWriter::with_capacity(1 << 18, file);
    let result = f(&mut w).and_then(|stats| {
        let file = w.into_inner().map_err(|e| Error::Io(e.into_error()))?;
        file.sync_all()
            .map_err(|e| io_err("can't flush", &tmp, e))?;
        fs::rename(&tmp, path).map_err(|e| io_err("can't write", path, e))?;
        sync_dir(path);
        Ok(stats)
    });
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Flushes the folder holding `path`, so the rename itself survives a power
/// cut. Best effort: the output is already in place.
#[cfg(unix)]
fn sync_dir(path: &Path) {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_: &Path) {}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn report(s: &Stats, args: &Args) {
    if s.truncated {
        eprintln!(
            "pcap-anon: warning: the input ends part way through a packet, which was left out"
        );
    }
    if args.quiet {
        return;
    }
    eprintln!(
        "pcap-anon: {}, {} IPv4 and {} IPv6 addresses, {} MACs",
        plural(s.packets, "packet", "packets"),
        s.ipv4,
        s.ipv6,
        s.macs
    );
    if s.cut > 0 {
        eprintln!(
            "pcap-anon: {} cut short at a header it could not read",
            plural(s.cut, "packet", "packets")
        );
    }
    if s.dropped_blocks > 0 {
        eprintln!(
            "pcap-anon: {} dropped (names, secrets or custom data)",
            plural(s.dropped_blocks, "pcapng block", "pcapng blocks")
        );
    }
    if s.payloads > 0 {
        eprintln!(
            "pcap-anon: {} still carry payload, which can hold names and addresses; --headers-only drops it",
            plural(s.payloads, "packet", "packets")
        );
    }
}
