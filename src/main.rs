// forensic - static, zero-dependency binary and file inspection engine
// Copyright (C) 2026 boredmeerkat
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

mod archive;
mod elf;
mod go;
mod hash;
mod inspect;
mod json;
mod lang;
mod macho;
mod magic;
mod par;
mod pe;
mod report;
mod scan;
mod source;
mod util;
mod zip;

use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use hash::Algo;
use magic::{Format, TextKind};
use report::{Analysis, FormatData, TOOL};
use source::Source;
use util::format_size;

static OUT_FAILED: AtomicBool = AtomicBool::new(false);
static ERR_FAILED: AtomicBool = AtomicBool::new(false);
static OUT_ERROR: Mutex<Option<io::Error>> = Mutex::new(None);

fn record_out_error(e: io::Error) {
    OUT_FAILED.store(true, Ordering::Relaxed);
    if let Ok(mut slot) = OUT_ERROR.lock()
        && slot.is_none()
    {
        *slot = Some(e);
    }
}

fn write_stdout(args: fmt::Arguments<'_>) {
    if OUT_FAILED.load(Ordering::Relaxed) {
        return;
    }
    if let Err(e) = io::stdout().write_fmt(args) {
        record_out_error(e);
    }
}

fn write_stderr(args: fmt::Arguments<'_>) {
    if ERR_FAILED.load(Ordering::Relaxed) {
        return;
    }
    if io::stderr().write_fmt(args).is_err() {
        ERR_FAILED.store(true, Ordering::Relaxed);
    }
}

macro_rules! emit {
    () => {};
    ($($arg:tt)*) => {
        write_stdout(format_args!($($arg)*))
    };
}

macro_rules! emitln {
    () => {
        write_stdout(format_args!("\n"))
    };
    ($($arg:tt)*) => {
        write_stdout(format_args!("{}\n", format_args!($($arg)*)))
    };
}

macro_rules! warn {
    () => {};
    ($($arg:tt)*) => {
        write_stderr(format_args!($($arg)*))
    };
}

macro_rules! warnln {
    () => {
        write_stderr(format_args!("\n"))
    };
    ($($arg:tt)*) => {
        write_stderr(format_args!("{}\n", format_args!($($arg)*)))
    };
}

const USAGE: &str = "\
forensic - static file and binary inspection engine

usage:
  forensic inspect [options] <file>...   full forensic report
  forensic hash    [options] <file>...   checksums only
  forensic strings [options] <file>...   extract printable strings
  forensic verify  <file> <digest>       verify a checksum
  forensic help | version

inspect options:
  --json              machine readable output
  --brief             one line per file
  --no-hash           skip checksums and entropy
  --hash <list>       crc32,md5,sha1,sha256,sha512 (default: crc32,sha1,sha256)
  --full              scan the whole file for language markers
  --all               list every archive entry (default: first 40)
  --max-read <bytes>  structural read cap (default/max: 256 MiB)
  --include-special   include virtual trees and special entries
  -r, --recursive     descend into directories

hash options:
  --algo <list>       default: sha256
  --check             verify GNU/forensic manifests (exit 3 on mismatch)
  --allow-outside     allow --check entries outside the manifest directory
  --json
  --include-special   include virtual trees and special entries
  -r, --recursive     descend into directories

strings options:
  -n <len>            minimum string length (default 4)
  -t                  print byte offsets
  --utf8              allow UTF-8 sequences
  --utf16             UTF-16LE strings
  --utf16be           UTF-16BE strings
  --max-string <len>  maximum bytes per string (default: 16 MiB)

use -- to end option parsing. exit codes: 0 ok, 1 error, 2 usage, 3 checksum mismatch
";

fn main() {
    reset_sigpipe();
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let mut code = dispatch(&args);
    if let Err(e) = io::stdout().flush() {
        record_out_error(e);
    }
    if OUT_FAILED.load(Ordering::Relaxed) {
        if !ERR_FAILED.load(Ordering::Relaxed)
            && let Ok(slot) = OUT_ERROR.lock()
            && let Some(e) = slot.as_ref()
            && e.kind() != io::ErrorKind::BrokenPipe
        {
            let _ = io::stderr().write_fmt(format_args!("forensic: write error: {e}\n"));
        }
        code = 1;
    }
    std::process::exit(code);
}

fn reset_sigpipe() {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn signal(sig: i32, handler: usize) -> usize;
        }
        const SIGPIPE: i32 = 13;
        const SIG_DFL: usize = 0;
        let _ = unsafe { signal(SIGPIPE, SIG_DFL) };
    }
}

fn dispatch(args: &[OsString]) -> i32 {
    let Some(cmd) = args.first() else {
        emit!("{USAGE}");
        return 0;
    };
    match cmd.to_str() {
        Some("inspect") => cmd_inspect(&args[1..]),
        Some("hash") => cmd_hash(&args[1..]),
        Some("strings") => cmd_strings(&args[1..]),
        Some("verify") => cmd_verify(&args[1..]),
        Some("help" | "-h" | "--help") => {
            emit!("{USAGE}");
            0
        }
        Some("version" | "-V" | "--version") => {
            emitln!("{TOOL}");
            0
        }
        Some("--") | Some("-") => cmd_inspect(args),
        Some(s) if s.starts_with('-') => {
            warnln!("forensic: unknown option: {s}");
            warn!("{USAGE}");
            2
        }
        _ => cmd_inspect(args),
    }
}

fn display_path(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn clean_path(path: &Path) -> String {
    util::clean(&display_path(path))
}

fn manifest_name(path: &Path) -> (String, bool) {
    #[cfg(unix)]
    let bytes: &[u8] = {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes()
    };
    #[cfg(not(unix))]
    let owned = path.to_string_lossy();
    #[cfg(not(unix))]
    let bytes: &[u8] = owned.as_bytes();
    let valid_utf8 = std::str::from_utf8(bytes).is_ok();
    let mut out = Vec::with_capacity(bytes.len());
    let mut escaped = false;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let push_hex = |out: &mut Vec<u8>, b: u8| {
        out.extend_from_slice(b"\\x");
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 15) as usize]);
    };
    for &b in bytes {
        match b {
            b'\\' => {
                out.extend_from_slice(b"\\\\");
                escaped = true;
            }
            b'\n' => {
                out.extend_from_slice(b"\\n");
                escaped = true;
            }
            b'\r' => {
                out.extend_from_slice(b"\\r");
                escaped = true;
            }
            b'\t' => {
                out.extend_from_slice(b"\\t");
                escaped = true;
            }
            0x20..=0x7e => out.push(b),
            0x00..=0x1f | 0x7f => {
                escaped = true;
                push_hex(&mut out, b);
            }
            _ if valid_utf8 => out.push(b),
            _ => {
                escaped = true;
                push_hex(&mut out, b);
            }
        }
    }
    (String::from_utf8(out).unwrap_or_default(), escaped)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn unescape_manifest_name(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        i += 1;
        let Some(&c) = bytes.get(i) else {
            return Err("trailing backslash in filename".into());
        };
        match c {
            b'\\' => out.push(b'\\'),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'x' => {
                let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                    return Err("incomplete hex escape in filename".into());
                };
                let (Some(hi), Some(lo)) = (hex_val(h1), hex_val(h2)) else {
                    return Err("invalid hex escape in filename".into());
                };
                out.push((hi << 4) | lo);
                i += 2;
            }
            _ => return Err(format!("invalid escape \\{} in filename", c as char)),
        }
        i += 1;
    }
    Ok(out)
}

#[cfg(unix)]
fn path_from_manifest_bytes(bytes: Vec<u8>) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    PathBuf::from(OsString::from_vec(bytes))
}

#[cfg(not(unix))]
fn path_from_manifest_bytes(bytes: Vec<u8>) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(&bytes).into_owned())
}

fn read_manifest_bytes(path: &Path) -> Result<Vec<u8>, String> {
    if path == Path::new("-") || path == Path::new("/dev/stdin") {
        let mut buf = Vec::new();
        let mut stdin = std::io::stdin().lock();
        stdin
            .by_ref()
            .take(source::MAX_READ + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("reading stdin: {e}"))?;
        if buf.len() as u64 > source::MAX_READ {
            return Err(format!(
                "manifest exceeds {} byte read cap",
                source::MAX_READ
            ));
        }
        return Ok(buf);
    }
    let src = Source::open(path).map_err(|e| e.to_string())?;
    if src.is_truncated() {
        return Err("manifest is a truncated pseudo-file".into());
    }
    if let Some(mem) = src.mem() {
        return Ok(mem.to_vec());
    }
    let file = src
        .file()
        .ok_or_else(|| "manifest is not readable".to_string())?;
    let mut buf = Vec::new();
    file.take(source::MAX_READ + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("reading manifest: {e}"))?;
    if buf.len() as u64 > source::MAX_READ {
        return Err(format!(
            "manifest exceeds {} byte read cap",
            source::MAX_READ
        ));
    }
    Ok(buf)
}

fn count_stdin(paths: &[PathBuf]) -> usize {
    paths
        .iter()
        .filter(|p| p.as_path() == Path::new("-") || p.as_path() == Path::new("/dev/stdin"))
        .count()
}

fn parse_algos(list: &str, default: &[Algo]) -> Result<Vec<Algo>, String> {
    let list = list.trim();
    if list.is_empty() {
        return Err("empty hash algorithm list".into());
    }
    let mut out = Vec::new();
    for part in list.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err("empty hash algorithm in list".into());
        }
        if part.eq_ignore_ascii_case("all") {
            for a in Algo::all() {
                if !out.contains(&a) {
                    out.push(a);
                }
            }
            continue;
        }
        match Algo::parse(part) {
            Some(a) => {
                if !out.contains(&a) {
                    out.push(a);
                }
            }
            None => return Err(format!("unknown hash algorithm: {part}")),
        }
    }
    if out.is_empty() {
        Ok(default.to_vec())
    } else {
        Ok(out)
    }
}

fn cmd_inspect(args: &[OsString]) -> i32 {
    let mut json_out = false;
    let mut brief = false;
    let mut no_hash = false;
    let mut algos: Option<Vec<Algo>> = None;
    let mut full = false;
    let mut list_all = false;
    let mut max_read: u64 = source::MAX_READ;
    let mut recursive = false;
    let mut include_special = false;
    let mut end_opts = false;
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if end_opts {
            paths.push(PathBuf::from(&args[i]));
            i += 1;
            continue;
        }
        let Some(arg) = args[i].to_str() else {
            paths.push(PathBuf::from(&args[i]));
            i += 1;
            continue;
        };
        match arg {
            "--json" => json_out = true,
            "--brief" => brief = true,
            "--no-hash" => no_hash = true,
            "--full" => full = true,
            "--all" => list_all = true,
            "-r" | "--recursive" => recursive = true,
            "--include-special" => include_special = true,
            "-h" | "--help" => {
                emit!("{USAGE}");
                return 0;
            }
            "--" => end_opts = true,
            "--hash" => {
                i += 1;
                match args.get(i).and_then(|v| v.to_str()) {
                    Some(list) => match parse_algos(list, &Algo::default_inspect()) {
                        Ok(a) => algos = Some(a),
                        Err(e) => {
                            warnln!("forensic: {e}");
                            return 2;
                        }
                    },
                    None => {
                        warnln!("forensic: --hash requires a value");
                        return 2;
                    }
                }
            }
            s if s.starts_with("--hash=") => match parse_algos(&s[7..], &Algo::default_inspect()) {
                Ok(a) => algos = Some(a),
                Err(e) => {
                    warnln!("forensic: {e}");
                    return 2;
                }
            },
            "--max-read" => {
                i += 1;
                match args
                    .get(i)
                    .and_then(|v| v.to_str())
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    Some(v) if v > source::MAX_READ => {
                        warnln!(
                            "forensic: --max-read capped at {} bytes",
                            format_size(source::MAX_READ)
                        );
                        max_read = source::MAX_READ;
                    }
                    Some(v) => max_read = v,
                    None => {
                        warnln!("forensic: --max-read requires a byte count");
                        return 2;
                    }
                }
            }
            s if s.starts_with('-') && s.len() > 1 => {
                warnln!("forensic: unknown option: {s}");
                return 2;
            }
            _ => paths.push(PathBuf::from(&args[i])),
        }
        i += 1;
    }
    if paths.is_empty() {
        warnln!("forensic: inspect requires a file argument");
        warn!("{USAGE}");
        return 2;
    }
    if count_stdin(&paths) > 1 {
        warnln!("forensic: stdin may only be used once");
        return 2;
    }
    let expanded = expand_paths(paths, recursive, include_special);
    let mut failed = !expanded.errors.is_empty();
    let mut json_entries = Vec::new();
    for (path, error) in &expanded.errors {
        warnln!("forensic: {}: {}", util::clean(path), util::clean(error));
        if json_out {
            json_entries.push(report::json_error_value(path, error));
        }
    }
    let paths = expanded.paths;
    let hashes = if no_hash {
        Vec::new()
    } else {
        algos.unwrap_or_else(|| Algo::default_inspect().to_vec())
    };
    let results: Vec<Result<Analysis, String>> = if parallel_files(&paths) {
        par::par_map(paths.len(), |i| {
            build_analysis(&paths[i], &hashes, full, max_read, list_all)
        })
    } else {
        paths
            .iter()
            .map(|p| build_analysis(p, &hashes, full, max_read, list_all))
            .collect()
    };
    let mut analyses = Vec::new();
    for (path, result) in paths.iter().zip(results) {
        match result {
            Ok(a) => {
                if json_out {
                    json_entries.push(report::json_value_with(&a, list_all));
                }
                analyses.push(a);
            }
            Err(e) => {
                warnln!("forensic: {}: {}", clean_path(path), util::clean(&e));
                failed = true;
                if json_out {
                    json_entries.push(report::json_error_value(&display_path(path), &e));
                }
            }
        }
    }
    if json_out {
        let mut out = String::new();
        if paths.len() == 1 && !recursive {
            if let Some(entry) = json_entries.first() {
                entry.write(&mut out);
                out.push('\n');
            }
        } else {
            json::J::Arr(json_entries).write(&mut out);
            out.push('\n');
        }
        emit!("{out}");
    } else {
        for (n, a) in analyses.iter().enumerate() {
            if brief {
                emit!("{}", report::brief(a));
            } else {
                if n > 0 {
                    emitln!();
                }
                emit!("{}", report::human_with(a, list_all));
            }
        }
    }
    if failed { 1 } else { 0 }
}

fn unix_meta(
    m: &fs::Metadata,
) -> (
    Option<u32>,
    Option<u32>,
    Option<u64>,
    Option<u64>,
    Option<u32>,
    Option<(i64, u32)>,
    Option<(i64, u32)>,
    Option<(i64, u32)>,
) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (
            Some(m.uid()),
            Some(m.gid()),
            Some(m.ino()),
            Some(m.nlink()),
            Some(m.mode()),
            Some((m.mtime(), m.mtime_nsec().max(0) as u32)),
            Some((m.ctime(), m.ctime_nsec().max(0) as u32)),
            Some((m.atime(), m.atime_nsec().max(0) as u32)),
        )
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        (None, None, None, None, None, None, None, None)
    }
}

fn build_analysis(
    path: &Path,
    algos: &[Algo],
    full: bool,
    max_read: u64,
    list_all: bool,
) -> Result<Analysis, String> {
    let p = path;
    let mut notes: Vec<String> = Vec::new();
    let from_stdin = path == Path::new("-");
    let mut stdin_truncated = false;
    let stdin_data = if from_stdin {
        let mut buf = Vec::new();
        std::io::stdin()
            .take(source::MAX_READ + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("reading stdin: {e}"))?;
        if buf.len() as u64 > source::MAX_READ {
            buf.truncate(source::MAX_READ as usize);
            stdin_truncated = true;
        }
        Some(buf)
    } else {
        None
    };
    let link_meta = if from_stdin {
        None
    } else {
        Some(fs::symlink_metadata(p).map_err(|e| e.to_string())?)
    };
    let mut kind = match &link_meta {
        Some(m) => kind_of(m),
        None => "stream".to_string(),
    };
    let mut symlink_target = None;
    let meta = match link_meta {
        None => None,
        Some(lm) if lm.file_type().is_symlink() => {
            symlink_target = fs::read_link(p)
                .ok()
                .map(|t| t.to_string_lossy().into_owned());
            match fs::metadata(p) {
                Ok(m) => {
                    kind = kind_of(&m);
                    Some(m)
                }
                Err(e) => {
                    notes.push(format!("dangling symlink ({e})"));
                    None
                }
            }
        }
        Some(lm) => Some(lm),
    };

    let mut size = match &stdin_data {
        Some(b) => b.len() as u64,
        None => meta.as_ref().map(|m| m.len()).unwrap_or(0),
    };
    if stdin_truncated {
        notes.push(format!(
            "stdin truncated at {} bytes",
            format_size(source::MAX_READ)
        ));
    }
    let (uid, gid, inode, nlink, mode, mtime, ctime, atime) = match &meta {
        Some(m) => unix_meta(m),
        None => (None, None, None, None, None, None, None, None),
    };

    let readable =
        stdin_data.is_some() || (matches!(kind.as_str(), "file" | "symlink") && meta.is_some());
    let mut magic_info = magic::Magic {
        format: magic::Format::Binary,
        description: if readable {
            "data".into()
        } else {
            kind.clone()
        },
        mime: "application/octet-stream".into(),
    };
    let mut entropy = None;
    let mut hashes_out = Vec::new();
    let mut format = FormatData::None;
    let mut scanbuf: Vec<u8> = Vec::new();
    let mut class_major = None;
    let mut pyc_magic = None;
    let mut shebang_line = None;
    let mut lua_bytecode = None;

    if readable {
        let src = match stdin_data {
            Some(buf) => Source::from_mem(buf),
            None => Source::open(p).map_err(|e| e.to_string())?,
        };
        size = src.full_len();
        if src.is_truncated() {
            notes.push(format!(
                "content truncated at {} bytes while reading pseudo-file",
                format_size(src.len())
            ));
        }
        if size > max_read {
            notes.push(format!(
                "file exceeds max read ({} bytes); prefix-based structural data may be incomplete",
                format_size(max_read)
            ));
        }
        let parse_src = src.capped(max_read).map_err(|e| e.to_string())?;
        let sample = parse_src.read(0, 64 * 1024).map_err(|e| e.to_string())?;
        magic_info = magic::detect(&sample, size);
        if magic_info.format == Format::Binary && size >= 512 {
            if let Ok(tail) = src.read(size - 512, 512) {
                if let Some(m) = magic::detect_trailer(&tail) {
                    magic_info = m;
                }
            }
        }

        let file_src = src.is_file_backed();
        let mut scan_result: Option<Result<scan::ScanReport, String>> = None;
        let mut structural_err: Option<String> = None;

        if !algos.is_empty() && !file_src {
            if let Some(buf) = src.mem() {
                let r = scan::scan_mem(buf, algos);
                entropy = Some(r.entropy);
                hashes_out = r.hashes;
            }
        }

        let allow_par = !par::nested();
        let spawn_hash = !algos.is_empty() && file_src && size >= scan::MIN_PARALLEL;
        if !algos.is_empty() && file_src && !spawn_hash {
            scan_result = Some(scan::scan_with(p, algos, allow_par).map_err(|e| e.to_string()));
        }
        std::thread::scope(|scope| {
            let hash_handle =
                if spawn_hash {
                    Some(scope.spawn(move || {
                        scan::scan_with(p, algos, allow_par).map_err(|e| e.to_string())
                    }))
                } else {
                    None
                };

            match magic_info.format {
                Format::Elf => match elf::parse(&parse_src) {
                    Ok(e) => format = FormatData::Elf(e),
                    Err(e) => notes.push(format!("elf parse failed: {e}")),
                },
                Format::Pe => match pe::parse(&parse_src) {
                    Ok(e) => format = FormatData::Pe(e),
                    Err(e) => notes.push(format!("pe parse failed: {e}")),
                },
                Format::MachO | Format::MachOFat => match macho::parse(&parse_src) {
                    Ok(e) => format = FormatData::MachO(e),
                    Err(e) => notes.push(format!("macho parse failed: {e}")),
                },
                Format::Zip => match zip::parse_with(&src, list_all) {
                    Ok(z) => format = FormatData::Zip(z),
                    Err(e) => notes.push(format!("zip parse failed: {e}")),
                },
                Format::Gzip => match archive::inspect_gzip_with(&parse_src, list_all) {
                    Ok(a) => format = FormatData::Archive(a),
                    Err(e) => notes.push(format!("gzip parse failed: {e}")),
                },
                Format::Tar => {
                    format = FormatData::Archive(archive::inspect_tar_with(&parse_src, list_all))
                }
                Format::JavaClass => {
                    if sample.len() >= 8 {
                        class_major = Some(u16::from_be_bytes([sample[6], sample[7]]));
                    }
                    let fields = inspect::java_class(&parse_src);
                    if !fields.is_empty() {
                        format = FormatData::Info("java class", fields);
                    }
                }
                Format::PythonBytecode(_) => {
                    if sample.len() >= 2 {
                        pyc_magic = Some(u16::from_le_bytes([sample[0], sample[1]]));
                    }
                }
                Format::LuaBytecode(v) => {
                    lua_bytecode = Some(v);
                }
                Format::Text(TextKind::Script) => {
                    if sample.starts_with(b"#!") {
                        let line = sample.split(|&b| b == b'\n').next().unwrap_or(&sample);
                        shebang_line = Some(String::from_utf8_lossy(&line[2..]).trim().to_string());
                    }
                }
                other => {
                    if let Some((title, fields)) = inspect::for_format(other, &parse_src) {
                        if !fields.is_empty() {
                            format = FormatData::Info(title, fields);
                        }
                    }
                }
            }

            match marker_scan(&parse_src, full, max_read) {
                Ok(b) => scanbuf = b,
                Err(e) => structural_err = Some(e),
            }

            if let Some(h) = hash_handle {
                scan_result = Some(
                    h.join()
                        .unwrap_or_else(|_| Err("hashing thread panicked".to_string())),
                );
            }
        });

        if let Some(e) = structural_err {
            return Err(e);
        }
        if let Some(result) = scan_result {
            match result {
                Ok(r) => {
                    entropy = Some(r.entropy);
                    hashes_out = r.hashes;
                }
                Err(e) => notes.push(format!("hashing failed: {e}")),
            }
        }
    } else if kind != "directory" {
        notes.push("not a regular file; content not scanned".into());
    }

    let symbols: &[String] = match &format {
        FormatData::Elf(e) => &e.symbols,
        _ => &[],
    };
    let (needed, dylibs, comment, producer, pe_imports, clr, go_ref) = match &format {
        FormatData::Elf(e) => (
            e.needed.clone(),
            Vec::new(),
            e.comment.clone(),
            e.producer.clone(),
            Vec::new(),
            None,
            e.go.as_ref(),
        ),
        FormatData::Pe(p) => (
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            p.imports.iter().map(|(d, _)| d.clone()).collect::<Vec<_>>(),
            p.clr.clone(),
            p.go.as_ref(),
        ),
        FormatData::MachO(m) => (
            Vec::new(),
            m.dylibs.iter().map(|(d, _)| d.clone()).collect::<Vec<_>>(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            None,
            m.go.as_ref(),
        ),
        _ => (
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            None,
            None,
        ),
    };

    let is_go = go_ref.is_some();
    let dotnet_version = clr.as_deref().and_then(|c| {
        if let Some(open) = c.find(" (") {
            c[open + 2..].trim_end_matches(')').to_string().into()
        } else {
            None
        }
    });
    let ctx = lang::Ctx {
        format: magic_info.format,
        scan: &scanbuf,
        symbols,
        needed: &needed,
        dylibs: &dylibs,
        comment: &comment,
        producer: &producer,
        is_go,
        go_version: go_ref.map(|g| g.version.as_str()),
        clr: clr.is_some(),
        dotnet_version: dotnet_version.as_deref(),
        class_major,
        pyc_magic,
        shebang: shebang_line.as_deref(),
        lua_bytecode,
        pe_imports: &pe_imports,
    };
    let languages = lang::detect(&ctx);

    let mut toolchain: Vec<String> = Vec::new();
    for c in comment.iter().chain(producer.iter()) {
        let c = util::clean(c);
        if !toolchain.contains(&c) {
            toolchain.push(c);
        }
    }
    if let Some(g) = go_ref {
        let t = format!("go {}", g.version);
        if !toolchain.contains(&t) {
            toolchain.push(t);
        }
    }

    let mut banners = lang::scan_banners(&scanbuf);
    banners.retain(|(l, _)| {
        !matches!(
            l.as_str(),
            "rustc"
                | "clang"
                | "GNU ld"
                | "LLD"
                | "glibc"
                | "musl"
                | "Go"
                | "Python"
                | "PHP"
                | "Ruby"
                | "Perl"
        )
    });

    Ok(Analysis {
        path: if from_stdin {
            "<stdin>".to_string()
        } else {
            display_path(path)
        },
        symlink_target,
        kind,
        size,
        mode,
        uid,
        gid,
        inode,
        nlink,
        mtime,
        ctime,
        atime,
        magic: magic_info,
        entropy,
        hashes: hashes_out,
        format,
        languages,
        toolchain,
        banners,
        notes,
    })
}

fn kind_of(m: &fs::Metadata) -> String {
    let ft = m.file_type();
    if ft.is_dir() {
        "directory".into()
    } else if ft.is_file() {
        "file".into()
    } else if ft.is_symlink() {
        "symlink".into()
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if ft.is_fifo() {
                return "pipe".into();
            }
            if ft.is_socket() {
                return "socket".into();
            }
            if ft.is_char_device() {
                return "char-device".into();
            }
            if ft.is_block_device() {
                return "block-device".into();
            }
        }
        "special".into()
    }
}

fn marker_scan(src: &Source, full: bool, max_read: u64) -> Result<Vec<u8>, String> {
    const CHUNK: u64 = 4 << 20;
    let len = src.len().min(max_read);
    if full {
        let chunks = len.div_ceil(CHUNK) as usize;
        if chunks <= 1 {
            return src.read(0, len).map_err(|e| e.to_string());
        }
        let parts = par::par_map(chunks, |i| {
            let off = i as u64 * CHUNK;
            let want = (len - off).min(CHUNK);
            src.read(off, want).map_err(|e| e.to_string())
        });
        let mut out = Vec::with_capacity(len as usize);
        for part in parts {
            out.extend_from_slice(&part?);
        }
        return Ok(out);
    }
    let mut starts: Vec<u64> = Vec::new();
    if len <= CHUNK {
        starts.push(0);
    } else {
        for frac in [0u64, 1, 2, 3] {
            let s = (len / 4) * frac;
            if !starts.contains(&s) {
                starts.push(s);
            }
        }
        let last = len.saturating_sub(CHUNK);
        if !starts.contains(&last) {
            starts.push(last);
        }
    }
    let parts = par::par_map(starts.len(), |i| {
        src.read(starts[i], CHUNK).map_err(|e| e.to_string())
    });
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(&part?);
    }
    Ok(out)
}

struct Expanded {
    paths: Vec<PathBuf>,
    errors: Vec<(String, String)>,
}

fn expand_paths(paths: Vec<PathBuf>, recursive: bool, include_special: bool) -> Expanded {
    if !recursive {
        return Expanded {
            paths,
            errors: Vec::new(),
        };
    }
    let mut out = Vec::new();
    let mut errors = Vec::new();
    let mut stack: Vec<(PathBuf, bool)> = paths.iter().rev().cloned().map(|p| (p, true)).collect();
    while let Some((p, is_root)) = stack.pop() {
        match fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => {
                if !is_root {
                    errors.push((display_path(&p), "skipping symlink".into()));
                    continue;
                }
                match fs::metadata(&p) {
                    Ok(t) if t.is_dir() => {
                        errors.push((display_path(&p), "skipping symlinked directory".into()));
                    }
                    Ok(t) => {
                        if !include_special && !t.is_file() {
                            errors.push((display_path(&p), "skipping non-regular file".into()));
                        } else {
                            out.push(p);
                        }
                    }
                    Err(e) => {
                        errors.push((display_path(&p), e.to_string()));
                        out.push(p);
                    }
                }
            }
            Ok(m) if m.is_dir() => {
                if !include_special && source::is_virtual_tree(&p) {
                    errors.push((display_path(&p), "skipping virtual filesystem".into()));
                    continue;
                }
                match fs::read_dir(&p) {
                    Ok(rd) => {
                        let mut entries: Vec<PathBuf> =
                            rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
                        entries.sort();
                        for e in entries.into_iter().rev() {
                            stack.push((e, false));
                        }
                    }
                    Err(e) => errors.push((display_path(&p), e.to_string())),
                }
            }
            Ok(m) => {
                if !include_special && !m.is_file() {
                    errors.push((display_path(&p), "skipping non-regular file".into()));
                } else {
                    out.push(p);
                }
            }
            Err(_) => out.push(p),
        }
    }
    Expanded { paths: out, errors }
}

fn parallel_files(paths: &[PathBuf]) -> bool {
    let t = par::threads();
    if paths.len() < 2 {
        return false;
    }
    if paths.len() >= t {
        return true;
    }
    !paths.iter().any(|p| {
        p != Path::new("-") && fs::metadata(p).map(|m| m.len()).unwrap_or(0) >= scan::MIN_PARALLEL
    })
}

fn cmd_hash(args: &[OsString]) -> i32 {
    let mut json_out = false;
    let mut check = false;
    let mut allow_outside = false;
    let mut algos = vec![Algo::Sha256];
    let mut recursive = false;
    let mut include_special = false;
    let mut end_opts = false;
    let mut files: Vec<PathBuf> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if end_opts {
            files.push(PathBuf::from(&args[i]));
            i += 1;
            continue;
        }
        let Some(arg) = args[i].to_str() else {
            files.push(PathBuf::from(&args[i]));
            i += 1;
            continue;
        };
        match arg {
            "--json" => json_out = true,
            "--check" => check = true,
            "--allow-outside" => allow_outside = true,
            "-r" | "--recursive" => recursive = true,
            "--include-special" => include_special = true,
            "-h" | "--help" => {
                emit!("{USAGE}");
                return 0;
            }
            "--" => end_opts = true,
            "--algo" | "--hash" => {
                i += 1;
                match args.get(i).and_then(|v| v.to_str()) {
                    Some(list) => match parse_algos(list, &[Algo::Sha256]) {
                        Ok(a) => algos = a,
                        Err(e) => {
                            warnln!("forensic: {e}");
                            return 2;
                        }
                    },
                    None => {
                        warnln!("forensic: --algo requires a value");
                        return 2;
                    }
                }
            }
            s if s.starts_with("--algo=") || s.starts_with("--hash=") => {
                match parse_algos(&s[7..], &[Algo::Sha256]) {
                    Ok(a) => algos = a,
                    Err(e) => {
                        warnln!("forensic: {e}");
                        return 2;
                    }
                }
            }
            s if s.starts_with('-') && s != "-" => {
                warnln!("forensic: unknown option: {s}");
                return 2;
            }
            _ => files.push(PathBuf::from(&args[i])),
        }
        i += 1;
    }
    if files.is_empty() {
        warnln!("forensic: hash requires at least one file");
        return 2;
    }
    if count_stdin(&files) > 1 {
        warnln!("forensic: stdin may only be used once");
        return 2;
    }
    if check {
        return cmd_hash_check(&files, json_out, allow_outside);
    }
    let expanded = expand_paths(files, recursive, include_special);
    let mut failed = !expanded.errors.is_empty();
    let mut json_entries = Vec::new();
    for (path, error) in &expanded.errors {
        warnln!("forensic: {}: {}", util::clean(path), util::clean(error));
        if json_out {
            json_entries.push(report::json_error_value(path, error));
        }
    }
    let files = expanded.paths;
    let job = |i: usize| -> Result<(u64, Vec<(Algo, String)>), String> {
        let path = &files[i];
        if path == Path::new("-") {
            let stdin = std::io::stdin();
            scan::hash_reader(stdin.lock(), &algos).map_err(|e| e.to_string())
        } else {
            scan::scan_hashes(path, &algos).map_err(|e| e.to_string())
        }
    };
    let results: Vec<Result<(u64, Vec<(Algo, String)>), String>> = if parallel_files(&files) {
        par::par_map(files.len(), job)
    } else {
        (0..files.len()).map(job).collect()
    };
    for (path, result) in files.iter().zip(results) {
        match result {
            Ok((size, hashes)) => {
                if json_out {
                    json_entries.push(json::J::obj(vec![
                        ("path", json::J::s(display_path(path))),
                        ("size", json::J::UInt(size)),
                        (
                            "hashes",
                            json::J::Obj(
                                hashes
                                    .iter()
                                    .map(|(a, h)| (a.name().to_string(), json::J::s(h)))
                                    .collect(),
                            ),
                        ),
                    ]));
                } else {
                    let (name, escaped) = manifest_name(path);
                    for (algo, h) in &hashes {
                        emitln!(
                            "{}{}  {}  {}",
                            if escaped { "\\" } else { "" },
                            algo.name(),
                            h,
                            name
                        );
                    }
                }
            }
            Err(e) => {
                warnln!("forensic: {}: {}", clean_path(path), util::clean(&e));
                failed = true;
                if json_out {
                    json_entries.push(report::json_error_value(&display_path(path), &e));
                }
            }
        }
    }
    if json_out {
        let mut out = String::new();
        json::J::Arr(json_entries).write(&mut out);
        emitln!("{out}");
    }
    if failed { 1 } else { 0 }
}

#[cfg(test)]
fn parse_manifest_line(line: &str) -> Result<Option<(Algo, String, PathBuf)>, String> {
    parse_manifest_line_bytes(line.as_bytes())
}

fn trim_ascii_start(mut bytes: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = bytes.split_first() {
        if b.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn parse_manifest_line_bytes(line: &[u8]) -> Result<Option<(Algo, String, PathBuf)>, String> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(None);
    }
    let line = trim_ascii_start(line);
    if line.first() == Some(&b'#') {
        return Ok(None);
    }
    let (line, escaped) = match line.strip_prefix(b"\\") {
        Some(rest) => (rest, true),
        None => (line, false),
    };
    let mut rest = trim_ascii_start(line);
    let mut explicit = None;

    if let Some(pos) = rest.iter().position(|b| b.is_ascii_whitespace()) {
        let first = &rest[..pos];
        if let Ok(first) = std::str::from_utf8(first)
            && let Some(algo) = Algo::parse(first)
        {
            let after = trim_ascii_start(&rest[pos..]);
            if after.first().is_some_and(|b| b.is_ascii_hexdigit()) {
                explicit = Some(algo);
                rest = after;
            }
        }
    }
    if let Some(pos) = rest.iter().position(|&b| b == b':')
        && let Ok(prefix) = std::str::from_utf8(&rest[..pos])
        && let Some(algo) = Algo::parse(prefix.trim())
    {
        explicit = Some(algo);
        rest = trim_ascii_start(&rest[pos + 1..]);
    }

    let end = rest
        .iter()
        .position(|b| b.is_ascii_whitespace())
        .ok_or_else(|| "malformed line".to_string())?;
    let digest_bytes = &rest[..end];
    if digest_bytes.is_empty() || !digest_bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        return Err("malformed digest".into());
    }
    let digest = std::str::from_utf8(digest_bytes)
        .expect("ascii hex")
        .to_ascii_lowercase();
    let after = &rest[end..];
    let filename = if let Some(s) = after.strip_prefix(b"  ") {
        s
    } else if let Some(s) = after.strip_prefix(b" *") {
        s
    } else if let Some(s) = after.strip_prefix(b"\t") {
        s.strip_prefix(b"*").unwrap_or(s)
    } else if let Some(s) = after.strip_prefix(b" ") {
        s
    } else {
        return Err("malformed separator".into());
    };
    if filename.is_empty() {
        return Err("missing filename".into());
    }
    let algo = match explicit {
        Some(algo) => {
            if algo.digest_len() != digest.len() {
                return Err(format!(
                    "{} digest must be {} hex chars",
                    algo.name(),
                    algo.digest_len()
                ));
            }
            algo
        }
        None => Algo::from_digest_len(digest.len())
            .ok_or_else(|| format!("unknown digest length {}", digest.len()))?,
    };
    let path = if escaped {
        path_from_manifest_bytes(unescape_manifest_name(filename)?)
    } else {
        path_from_manifest_bytes(filename.to_vec())
    };
    Ok(Some((algo, digest, path)))
}

fn resolve_manifest_path(
    base: &Path,
    base_canon: Option<&Path>,
    name: PathBuf,
    allow_outside: bool,
) -> Result<PathBuf, String> {
    if allow_outside {
        return Ok(base.join(name));
    }
    if name.is_absolute()
        || name.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(format!(
            "manifest path escapes manifest directory: {}",
            name.to_string_lossy()
        ));
    }
    let joined = base.join(&name);
    let Some(base_canon) = base_canon else {
        return Ok(joined);
    };
    match fs::canonicalize(&joined) {
        Ok(target) if target.starts_with(base_canon) => Ok(target),
        Ok(_) => Err(format!(
            "manifest path escapes manifest directory: {}",
            name.to_string_lossy()
        )),
        Err(_) => Ok(joined),
    }
}

fn cmd_hash_check(manifests: &[PathBuf], json_out: bool, allow_outside: bool) -> i32 {
    let mut ok = 0usize;
    let mut bad = 0usize;
    let mut errs = 0usize;
    let mut entries = Vec::new();
    let mut jobs: Vec<(String, Algo, String, PathBuf)> = Vec::new();
    for manifest in manifests {
        let from_stdin = manifest == Path::new("-") || manifest == Path::new("/dev/stdin");
        let text = match read_manifest_bytes(manifest) {
            Ok(text) => text,
            Err(e) => {
                warnln!("forensic: {}: {}", clean_path(manifest), util::clean(&e));
                errs += 1;
                if json_out {
                    entries.push(report::json_error_value(&display_path(manifest), &e));
                }
                continue;
            }
        };
        let base = if from_stdin {
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
        } else {
            manifest
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .to_path_buf()
        };
        let base_canon = if allow_outside {
            None
        } else {
            match fs::canonicalize(&base) {
                Ok(p) => Some(p),
                Err(e) => {
                    let msg = format!("cannot resolve manifest directory: {e}");
                    warnln!("forensic: {}: {}", clean_path(manifest), util::clean(&msg));
                    errs += 1;
                    if json_out {
                        entries.push(report::json_error_value(&display_path(manifest), &msg));
                    }
                    continue;
                }
            }
        };
        for (lineno, line) in text.split(|&b| b == b'\n').enumerate() {
            match parse_manifest_line_bytes(line) {
                Ok(None) => {}
                Ok(Some((algo, digest, name))) => {
                    let display = manifest_name(&base.join(&name)).0;
                    match resolve_manifest_path(&base, base_canon.as_deref(), name, allow_outside) {
                        Ok(path) => jobs.push((display, algo, digest, path)),
                        Err(e) => {
                            warnln!(
                                "forensic: {}:{}: {}",
                                clean_path(manifest),
                                lineno + 1,
                                util::clean(&e)
                            );
                            errs += 1;
                            if json_out {
                                entries.push(report::json_error_value(
                                    &format!("{}:{}", display_path(manifest), lineno + 1),
                                    &e,
                                ));
                            }
                        }
                    }
                }
                Err(e) => {
                    warnln!(
                        "forensic: {}:{}: {}",
                        clean_path(manifest),
                        lineno + 1,
                        util::clean(&e)
                    );
                    errs += 1;
                    if json_out {
                        entries.push(report::json_error_value(
                            &format!("{}:{}", display_path(manifest), lineno + 1),
                            &e,
                        ));
                    }
                }
            }
        }
    }
    let results = par::par_map(jobs.len(), |i| {
        let (_, algo, _, path) = &jobs[i];
        scan::scan_hashes(path, &[*algo])
            .map(|(_, h)| h[0].1.clone())
            .map_err(|e| e.to_string())
    });
    for ((display, algo, digest, _), result) in jobs.into_iter().zip(results) {
        match result {
            Ok(actual) => {
                let pass = actual.eq_ignore_ascii_case(&digest);
                if pass {
                    ok += 1;
                } else {
                    bad += 1;
                }
                if json_out {
                    entries.push(json::J::obj(vec![
                        ("path", json::J::s(&display)),
                        ("algo", json::J::s(algo.name())),
                        ("expected", json::J::s(&digest)),
                        ("actual", json::J::s(&actual)),
                        ("ok", json::J::Bool(pass)),
                    ]));
                } else if pass {
                    emitln!("{}: OK", util::clean(&display));
                } else {
                    emitln!("{}: FAILED", util::clean(&display));
                }
            }
            Err(e) => {
                bad += 1;
                if json_out {
                    entries.push(json::J::obj(vec![
                        ("path", json::J::s(&display)),
                        ("algo", json::J::s(algo.name())),
                        ("expected", json::J::s(&digest)),
                        ("actual", json::J::Null),
                        ("ok", json::J::Bool(false)),
                        ("error", json::J::s(&e)),
                    ]));
                } else {
                    emitln!(
                        "{}: FAILED open or read ({})",
                        util::clean(&display),
                        util::clean(&e)
                    );
                }
            }
        }
    }
    if json_out {
        let mut out = String::new();
        json::J::Arr(entries).write(&mut out);
        emitln!("{out}");
    } else if bad > 0 || errs > 0 {
        warnln!("forensic: {ok} ok, {bad} failed, {errs} errors");
    }
    if errs > 0 {
        1
    } else if bad > 0 {
        3
    } else {
        0
    }
}

const DEFAULT_MAX_STRING: usize = 16 * 1024 * 1024;

fn cmd_strings(args: &[OsString]) -> i32 {
    let mut min_len = 4usize;
    let mut offsets = false;
    let mut utf8 = false;
    let mut utf16: Option<bool> = None;
    let mut max_string = DEFAULT_MAX_STRING;
    let mut end_opts = false;
    let mut files: Vec<PathBuf> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if end_opts {
            files.push(PathBuf::from(&args[i]));
            i += 1;
            continue;
        }
        let Some(arg) = args[i].to_str() else {
            files.push(PathBuf::from(&args[i]));
            i += 1;
            continue;
        };
        match arg {
            "-n" => {
                i += 1;
                match args
                    .get(i)
                    .and_then(|v| v.to_str())
                    .and_then(|v| v.parse::<usize>().ok())
                {
                    Some(v) if v > 0 => min_len = v,
                    _ => {
                        warnln!("forensic: -n requires a positive integer");
                        return 2;
                    }
                }
            }
            s if s.starts_with("-n") && s.len() > 2 => match s[2..].parse::<usize>() {
                Ok(v) if v > 0 => min_len = v,
                _ => {
                    warnln!("forensic: -n requires a positive integer");
                    return 2;
                }
            },
            "-t" => offsets = true,
            "--utf8" => utf8 = true,
            "--utf16" | "--utf16le" => utf16 = Some(false),
            "--utf16be" => utf16 = Some(true),
            "--max-string" => {
                i += 1;
                match args
                    .get(i)
                    .and_then(|v| v.to_str())
                    .and_then(|v| v.parse::<usize>().ok())
                {
                    Some(v) if v > 0 => max_string = v,
                    _ => {
                        warnln!("forensic: --max-string requires a positive integer");
                        return 2;
                    }
                }
            }
            "-h" | "--help" => {
                emit!("{USAGE}");
                return 0;
            }
            "--" => end_opts = true,
            s if s.starts_with('-') && s != "-" => {
                warnln!("forensic: unknown option: {s}");
                return 2;
            }
            _ => files.push(PathBuf::from(&args[i])),
        }
        i += 1;
    }
    if files.is_empty() {
        warnln!("forensic: strings requires a file argument");
        return 2;
    }
    if count_stdin(&files) > 1 {
        warnln!("forensic: stdin may only be used once");
        return 2;
    }
    let mut failed = false;
    for file in &files {
        if strings_one(file, min_len, offsets, utf8, utf16, max_string) != 0 {
            failed = true;
        }
    }
    if failed { 1 } else { 0 }
}

fn strings_scan_emit<R: Read>(
    reader: R,
    min_len: usize,
    offsets: bool,
    utf8: bool,
    utf16: Option<bool>,
    max_string: usize,
) -> io::Result<()> {
    strings_scan_reader(reader, min_len, offsets, utf8, utf16, max_string, |line| {
        emitln!("{line}");
    })
}

fn strings_one(
    file: &Path,
    min_len: usize,
    offsets: bool,
    utf8: bool,
    utf16: Option<bool>,
    max_string: usize,
) -> i32 {
    if file == Path::new("-") {
        let stdin = std::io::stdin();
        return match strings_scan_emit(stdin.lock(), min_len, offsets, utf8, utf16, max_string) {
            Ok(()) => 0,
            Err(e) => {
                warnln!("forensic: -: {}", util::clean(&e.to_string()));
                1
            }
        };
    }
    let meta = match fs::metadata(file) {
        Ok(m) => m,
        Err(e) => {
            warnln!(
                "forensic: {}: {}",
                clean_path(file),
                util::clean(&e.to_string())
            );
            return 1;
        }
    };
    if meta.is_file() {
        if file != Path::new("/dev/stdin") && source::is_virtual_file(file) {
            let src = match Source::open(file) {
                Ok(src) => src,
                Err(e) => {
                    warnln!(
                        "forensic: {}: {}",
                        clean_path(file),
                        util::clean(&e.to_string())
                    );
                    return 1;
                }
            };
            if src.is_truncated() {
                warnln!(
                    "forensic: {}: pseudo-file exceeds read cap; refusing partial scan",
                    clean_path(file)
                );
                return 1;
            }
            let result = if let Some(buf) = src.mem() {
                strings_scan_emit(buf, min_len, offsets, utf8, utf16, max_string)
            } else if let Some(f) = src.file() {
                strings_scan_emit(f, min_len, offsets, utf8, utf16, max_string)
            } else {
                Ok(())
            };
            return match result {
                Ok(()) => 0,
                Err(e) => {
                    warnln!(
                        "forensic: {}: {}",
                        clean_path(file),
                        util::clean(&e.to_string())
                    );
                    1
                }
            };
        }
        if file != Path::new("/dev/stdin")
            && meta.len() >= 2 * STRINGS_CHUNK
            && par::threads() > 1
            && let Some(code) = strings_parallel(file, min_len, offsets, utf8, utf16, max_string)
        {
            return code;
        }
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_fifo() {
                warnln!("forensic: {}: not a regular file or pipe", clean_path(file));
                return 1;
            }
        }
        #[cfg(not(unix))]
        {
            warnln!("forensic: {}: not a regular file", clean_path(file));
            return 1;
        }
    }
    let reader: Box<dyn Read> = match fs::File::open(file) {
        Ok(f) => Box::new(f),
        Err(e) => {
            warnln!(
                "forensic: {}: {}",
                clean_path(file),
                util::clean(&e.to_string())
            );
            return 1;
        }
    };
    if let Err(e) = strings_scan_emit(reader, min_len, offsets, utf8, utf16, max_string) {
        warnln!(
            "forensic: {}: {}",
            clean_path(file),
            util::clean(&e.to_string())
        );
        return 1;
    }
    0
}

const STRINGS_CHUNK: u64 = 1 << 20;

fn strings_scan_reader<R: Read, F: FnMut(String)>(
    mut reader: R,
    min_len: usize,
    offsets: bool,
    utf8: bool,
    utf16: Option<bool>,
    max_string: usize,
    mut emit: F,
) -> io::Result<()> {
    let mut scan_state = match utf16 {
        None => Scanner::Ascii(StringScanner::new(min_len, offsets, utf8, max_string)),
        Some(be) => Scanner::Utf16(Utf16Scanner::new(min_len, offsets, be, max_string)),
    };
    let mut buf = vec![0u8; 1 << 20];
    let mut offset = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        scan_state.feed(&buf[..n], offset);
        offset += n as u64;
        for line in scan_state.drain_lines() {
            emit(line);
        }
    }
    scan_state.finish();
    for line in scan_state.drain_lines() {
        emit(line);
    }
    Ok(())
}

fn strings_parallel(
    file: &Path,
    min_len: usize,
    offsets: bool,
    utf8: bool,
    utf16: Option<bool>,
    max_string: usize,
) -> Option<i32> {
    let src = Source::open(file).ok()?;
    if !src.is_file_backed() || src.len() < 2 * STRINGS_CHUNK || par::threads() <= 1 {
        return None;
    }
    match strings_scan_parallel(&src, src.len(), min_len, offsets, utf8, utf16, max_string) {
        Ok(lines) => {
            for line in lines {
                emitln!("{line}");
            }
            Some(0)
        }
        Err(e) => {
            warnln!("forensic: {}: {}", clean_path(file), util::clean(&e));
            Some(1)
        }
    }
}

fn strings_scan_parallel(
    src: &Source,
    len: u64,
    min_len: usize,
    offsets: bool,
    utf8: bool,
    utf16: Option<bool>,
    max_string: usize,
) -> Result<Vec<String>, String> {
    const WAVE: usize = 16;
    let nchunks = len.div_ceil(STRINGS_CHUNK) as usize;
    let mut merger = RunMerger::new(min_len, offsets, utf8, utf16, max_string);
    let mut idx = 0usize;
    while idx < nchunks {
        let end = (idx + WAVE).min(nchunks);
        let parts = par::par_map(end - idx, |k| {
            let i = idx + k;
            let off = i as u64 * STRINGS_CHUNK;
            let want = (len - off).min(STRINGS_CHUNK);
            src.read(off, want)
                .map(|data| {
                    scan_strings_chunk(&data, off, min_len, offsets, utf8, utf16, max_string)
                })
                .map_err(|e| e.to_string())
        });
        for part in parts {
            merger.push(part?);
        }
        idx = end;
    }
    merger.finish();
    Ok(merger.lines)
}

#[derive(Clone, Copy, PartialEq)]
enum FlushReason {
    Terminator,
    Cap,
    Boundary,
}

enum SegmentData {
    Bytes(Vec<u8>),
    Units(Vec<u16>),
}

struct Segment {
    start: u64,
    reason: FlushReason,
    data: SegmentData,
}

fn scan_strings_chunk(
    data: &[u8],
    base: u64,
    min_len: usize,
    offsets: bool,
    utf8: bool,
    utf16: Option<bool>,
    max_string: usize,
) -> Vec<Segment> {
    match utf16 {
        None => {
            let mut s = StringScanner::new(min_len, offsets, utf8, max_string);
            s.raw = true;
            s.feed(data, base);
            s.flush(FlushReason::Boundary);
            s.segments
        }
        Some(be) => {
            let mut s = Utf16Scanner::new(min_len, offsets, be, max_string);
            s.raw = true;
            s.feed(data, base);
            s.flush(FlushReason::Boundary);
            s.segments
        }
    }
}

struct RunMerger {
    min_len: usize,
    offsets: bool,
    utf8: bool,
    utf16: Option<bool>,
    max_string: usize,
    lines: Vec<String>,
    active: bool,
    start: u64,
    buf: Vec<u8>,
    units: Vec<u16>,
    prev: FlushReason,
}

impl RunMerger {
    fn new(
        min_len: usize,
        offsets: bool,
        utf8: bool,
        utf16: Option<bool>,
        max_string: usize,
    ) -> Self {
        RunMerger {
            min_len,
            offsets,
            utf8,
            utf16,
            max_string,
            lines: Vec::new(),
            active: false,
            start: 0,
            buf: Vec::new(),
            units: Vec::new(),
            prev: FlushReason::Terminator,
        }
    }

    fn end(&self) -> u64 {
        if self.utf16.is_none() {
            self.start + self.buf.len() as u64
        } else {
            self.start + 2 * self.units.len() as u64
        }
    }

    fn push(&mut self, segments: Vec<Segment>) {
        for seg in segments {
            if self.active && (seg.start != self.end() || self.prev == FlushReason::Terminator) {
                self.finalize();
            }
            if !self.active {
                self.active = true;
                self.start = seg.start;
                self.buf.clear();
                self.units.clear();
            }
            match seg.data {
                SegmentData::Bytes(bytes) => {
                    if self.utf16.is_some() {
                        continue;
                    }
                    self.buf.extend_from_slice(&bytes);
                    while self.buf.len() >= self.max_string {
                        let piece: Vec<u8> = self.buf.drain(..self.max_string).collect();
                        render_ascii(
                            &mut self.lines,
                            self.start,
                            &piece,
                            self.min_len,
                            self.offsets,
                            self.utf8,
                        );
                        self.start += self.max_string as u64;
                    }
                }
                SegmentData::Units(units) => {
                    if self.utf16.is_none() {
                        continue;
                    }
                    self.units.extend_from_slice(&units);
                    let cap_units = (self.max_string / 2).max(1);
                    while self.units.len() >= cap_units {
                        let piece: Vec<u16> = self.units.drain(..cap_units).collect();
                        render_utf16(
                            &mut self.lines,
                            self.start,
                            &piece,
                            self.min_len,
                            self.offsets,
                        );
                        self.start += 2 * cap_units as u64;
                    }
                }
            }
            self.prev = seg.reason;
        }
    }

    fn finalize(&mut self) {
        if !self.buf.is_empty() {
            let piece = std::mem::take(&mut self.buf);
            render_ascii(
                &mut self.lines,
                self.start,
                &piece,
                self.min_len,
                self.offsets,
                self.utf8,
            );
        }
        if !self.units.is_empty() {
            let piece = std::mem::take(&mut self.units);
            render_utf16(
                &mut self.lines,
                self.start,
                &piece,
                self.min_len,
                self.offsets,
            );
        }
        self.active = false;
    }

    fn finish(&mut self) {
        self.finalize();
    }
}

fn render_ascii(
    lines: &mut Vec<String>,
    start: u64,
    raw: &[u8],
    min_len: usize,
    offsets: bool,
    utf8: bool,
) {
    let text: String = if utf8 {
        String::from_utf8_lossy(raw)
            .chars()
            .filter(|c| *c != '\u{FFFD}' && (!c.is_control() || *c == '\t'))
            .collect()
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };
    if text.chars().count() >= min_len {
        if offsets {
            lines.push(format!("{:>10x}  {}", start, text));
        } else {
            lines.push(text);
        }
    }
}

fn render_utf16(lines: &mut Vec<String>, start: u64, raw: &[u16], min_len: usize, offsets: bool) {
    let text = String::from_utf16_lossy(raw);
    if text.chars().count() >= min_len {
        if offsets {
            lines.push(format!("{:>10x}  {}", start, text));
        } else {
            lines.push(text);
        }
    }
}

enum Scanner {
    Ascii(StringScanner),
    Utf16(Utf16Scanner),
}

impl Scanner {
    fn feed(&mut self, data: &[u8], base: u64) {
        match self {
            Scanner::Ascii(s) => s.feed(data, base),
            Scanner::Utf16(s) => s.feed(data, base),
        }
    }

    fn finish(&mut self) {
        match self {
            Scanner::Ascii(s) => s.finish(),
            Scanner::Utf16(s) => s.finish(),
        }
    }

    fn drain_lines(&mut self) -> Vec<String> {
        match self {
            Scanner::Ascii(s) => std::mem::take(&mut s.lines),
            Scanner::Utf16(s) => std::mem::take(&mut s.lines),
        }
    }
}

struct Utf16Scanner {
    min_len: usize,
    offsets: bool,
    be: bool,
    max_units: usize,
    pending: Option<(u8, u64)>,
    start: Option<u64>,
    units: Vec<u16>,
    lines: Vec<String>,
    segments: Vec<Segment>,
    raw: bool,
    seen: bool,
}

impl Utf16Scanner {
    fn new(min_len: usize, offsets: bool, be: bool, max_string: usize) -> Self {
        Utf16Scanner {
            min_len,
            offsets,
            be,
            max_units: (max_string / 2).max(1),
            pending: None,
            start: None,
            units: Vec::new(),
            lines: Vec::new(),
            segments: Vec::new(),
            raw: false,
            seen: false,
        }
    }

    fn decode(&self, a: u8, b: u8) -> u16 {
        if self.be {
            u16::from_be_bytes([a, b])
        } else {
            u16::from_le_bytes([a, b])
        }
    }

    fn feed(&mut self, data: &[u8], base: u64) {
        let mut i = 0usize;
        if let Some((p, poff)) = self.pending.take() {
            if data.is_empty() {
                self.pending = Some((p, poff));
                return;
            }
            let unit = self.decode(p, data[0]);
            self.unit(unit, poff);
            i = 1;
        }
        while i + 1 < data.len() {
            let unit = self.decode(data[i], data[i + 1]);
            self.unit(unit, base + i as u64);
            i += 2;
        }
        if i < data.len() {
            self.pending = Some((data[i], base + i as u64));
        }
    }

    fn unit(&mut self, unit: u16, abs: u64) {
        if !(0x20..0x7f).contains(&unit) && unit != 0x09 {
            self.flush(FlushReason::Terminator);
            return;
        }
        if self.start.is_none() {
            self.start = Some(abs);
        }
        self.units.push(unit);
        if self.units.len() >= self.max_units {
            self.flush(FlushReason::Cap);
        }
    }

    fn flush(&mut self, reason: FlushReason) {
        let Some(start) = self.start.take() else {
            self.units.clear();
            return;
        };
        if self.raw
            && self.seen
            && reason != FlushReason::Boundary
            && self.units.len() < self.min_len
        {
            self.units.clear();
            return;
        }
        let raw = std::mem::take(&mut self.units);
        if self.raw {
            self.seen = true;
            self.segments.push(Segment {
                start,
                reason,
                data: SegmentData::Units(raw),
            });
            return;
        }
        render_utf16(&mut self.lines, start, &raw, self.min_len, self.offsets);
    }

    fn finish(&mut self) {
        self.flush(FlushReason::Terminator);
    }
}

struct StringScanner {
    min_len: usize,
    offsets: bool,
    utf8: bool,
    max_string: usize,
    start: Option<u64>,
    buf: Vec<u8>,
    lines: Vec<String>,
    segments: Vec<Segment>,
    raw: bool,
    seen: bool,
}

impl StringScanner {
    fn new(min_len: usize, offsets: bool, utf8: bool, max_string: usize) -> Self {
        StringScanner {
            min_len,
            offsets,
            utf8,
            max_string,
            start: None,
            buf: Vec::new(),
            lines: Vec::new(),
            segments: Vec::new(),
            raw: false,
            seen: false,
        }
    }

    fn feed(&mut self, data: &[u8], base: u64) {
        for (i, &b) in data.iter().enumerate() {
            let keep = crate::util::is_printable_ascii(b) || (self.utf8 && b >= 0x80);
            if !keep {
                self.flush(FlushReason::Terminator);
                continue;
            }
            if self.start.is_none() {
                self.start = Some(base + i as u64);
            }
            self.buf.push(b);
            if self.buf.len() >= self.max_string {
                self.flush(FlushReason::Cap);
            }
        }
    }

    fn flush(&mut self, reason: FlushReason) {
        let Some(start) = self.start.take() else {
            self.buf.clear();
            return;
        };
        if self.raw && self.seen && reason != FlushReason::Boundary && self.buf.len() < self.min_len
        {
            self.buf.clear();
            return;
        }
        let raw = std::mem::take(&mut self.buf);
        if self.raw {
            self.seen = true;
            self.segments.push(Segment {
                start,
                reason,
                data: SegmentData::Bytes(raw),
            });
            return;
        }
        render_ascii(
            &mut self.lines,
            start,
            &raw,
            self.min_len,
            self.offsets,
            self.utf8,
        );
    }

    fn finish(&mut self) {
        self.flush(FlushReason::Terminator);
    }
}

fn cmd_verify(args: &[OsString]) -> i32 {
    let mut end_opts = false;
    let mut positional: Vec<&OsString> = Vec::new();
    for arg in args {
        if end_opts {
            positional.push(arg);
            continue;
        }
        let Some(s) = arg.to_str() else {
            positional.push(arg);
            continue;
        };
        match s {
            "-h" | "--help" => {
                emit!("{USAGE}");
                return 0;
            }
            "--" => end_opts = true,
            s if s.starts_with('-') && s != "-" => {
                warnln!("forensic: unknown option: {s}");
                return 2;
            }
            _ => positional.push(arg),
        }
    }
    if positional.len() != 2 {
        warnln!("forensic: usage: forensic verify <file> <digest>");
        return 2;
    }
    let file = Path::new(&positional[0]);
    let Some(raw) = positional[1].to_str() else {
        warnln!("forensic: digest must be UTF-8 hexadecimal");
        return 2;
    };
    let raw = raw.trim().to_ascii_lowercase();
    let (pref, expected) = match raw.split_once(':') {
        Some((a, d)) => (Some(a.to_string()), d.trim().to_string()),
        None => (None, raw),
    };
    if expected.is_empty() || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        warnln!("forensic: digest must be hexadecimal");
        return 2;
    }
    let algo = match pref {
        Some(a) => match Algo::parse(&a) {
            Some(algo) => algo,
            None => {
                warnln!(
                    "forensic: unknown digest algorithm '{a}' (crc32, md5, sha1, sha256, sha512)"
                );
                return 2;
            }
        },
        None => match expected.len() {
            8 => Algo::Crc32,
            32 => Algo::Md5,
            40 => Algo::Sha1,
            64 => Algo::Sha256,
            128 => Algo::Sha512,
            n => {
                warnln!(
                    "forensic: unsupported digest length {n} (expected 8, 32, 40, 64 or 128 hex chars)"
                );
                return 2;
            }
        },
    };
    if expected.len() != algo.digest_len() {
        warnln!(
            "forensic: {} digest must be {} hex chars (got {})",
            algo.name(),
            algo.digest_len(),
            expected.len()
        );
        return 2;
    }
    let result = if file == Path::new("-") {
        scan::hash_reader(std::io::stdin().lock(), &[algo])
            .map(|(_, h)| h[0].1.clone())
            .map_err(|e| e.to_string())
    } else {
        scan::scan_hashes(file, &[algo])
            .map(|(_, h)| h[0].1.clone())
            .map_err(|e| e.to_string())
    };
    match result {
        Ok(actual) => {
            if actual == expected {
                emitln!("{}: OK ({}  {})", clean_path(file), algo.name(), actual);
                0
            } else {
                emitln!("{}: FAILED", clean_path(file));
                emitln!("  expected {}: {expected}", algo.name());
                emitln!("  actual   {}: {actual}", algo.name());
                3
            }
        }
        Err(e) => {
            warnln!("forensic: {}: {}", clean_path(file), util::clean(&e));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elf64_header() -> Vec<u8> {
        let mut d = vec![0u8; 64];
        d[0..4].copy_from_slice(b"\x7fELF");
        d[4] = 2;
        d[5] = 1;
        d[6] = 1;
        d[16..18].copy_from_slice(&2u16.to_le_bytes());
        d[18..20].copy_from_slice(&62u16.to_le_bytes());
        d[20..24].copy_from_slice(&1u32.to_le_bytes());
        d[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
        d[32..40].copy_from_slice(&64u64.to_le_bytes());
        d[40..48].copy_from_slice(&120u64.to_le_bytes());
        d[52..54].copy_from_slice(&64u16.to_le_bytes());
        d[54..56].copy_from_slice(&56u16.to_le_bytes());
        d[56..58].copy_from_slice(&1u16.to_le_bytes());
        d[58..60].copy_from_slice(&64u16.to_le_bytes());
        d
    }

    #[test]
    fn elf_extended_section_count() {
        let mut d = elf64_header();
        d[60..62].copy_from_slice(&0u16.to_le_bytes());
        d[62..64].copy_from_slice(&0u16.to_le_bytes());
        d.resize(184, 0);
        d[152..160].copy_from_slice(&1u64.to_le_bytes());
        let info = elf::parse(&Source::from_mem(d)).unwrap();
        assert_eq!(info.section_count, 1);
    }

    #[test]
    fn elf_package_note_and_debug_link() {
        let json = br#"{"type":"rpm"}"#;
        let mut note = Vec::new();
        note.extend_from_slice(&4u32.to_le_bytes());
        note.extend_from_slice(&(json.len() as u32).to_le_bytes());
        note.extend_from_slice(&0xcafeu32.to_le_bytes());
        note.extend_from_slice(b"FDO\0");
        note.extend_from_slice(json);
        while note.len() % 4 != 0 {
            note.push(0);
        }

        let debug_name = b"libfoo.so.debug\0";
        let shstr = b"\0.gnu_debuglink\0.shstrtab\0";

        let phoff = 64usize;
        let note_off = phoff + 56;
        let debug_off = note_off + note.len();
        let str_off = debug_off + debug_name.len();
        let shoff = (str_off + shstr.len() + 7) & !7;

        let mut d = elf64_header();
        d[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
        d[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        d[54..56].copy_from_slice(&56u16.to_le_bytes());
        d[56..58].copy_from_slice(&1u16.to_le_bytes());
        d[58..60].copy_from_slice(&64u16.to_le_bytes());
        d[60..62].copy_from_slice(&3u16.to_le_bytes());
        d[62..64].copy_from_slice(&2u16.to_le_bytes());

        let mut ph = vec![0u8; 56];
        ph[0..4].copy_from_slice(&4u32.to_le_bytes());
        ph[4..8].copy_from_slice(&4u32.to_le_bytes());
        ph[8..16].copy_from_slice(&(note_off as u64).to_le_bytes());
        ph[16..24].copy_from_slice(&(note_off as u64).to_le_bytes());
        ph[24..32].copy_from_slice(&(note_off as u64).to_le_bytes());
        ph[32..40].copy_from_slice(&(note.len() as u64).to_le_bytes());
        ph[40..48].copy_from_slice(&(note.len() as u64).to_le_bytes());
        ph[48..56].copy_from_slice(&4u64.to_le_bytes());
        d.extend_from_slice(&ph);
        assert_eq!(d.len(), note_off);
        d.extend_from_slice(&note);
        d.extend_from_slice(debug_name);
        d.extend_from_slice(shstr);
        d.resize(shoff, 0);

        d.extend_from_slice(&[0u8; 64]);
        let mut sh = vec![0u8; 64];
        sh[0..4].copy_from_slice(&1u32.to_le_bytes());
        sh[4..8].copy_from_slice(&1u32.to_le_bytes());
        sh[24..32].copy_from_slice(&(debug_off as u64).to_le_bytes());
        sh[32..40].copy_from_slice(&(debug_name.len() as u64).to_le_bytes());
        sh[48..56].copy_from_slice(&1u64.to_le_bytes());
        d.extend_from_slice(&sh);
        let mut sh = vec![0u8; 64];
        sh[0..4].copy_from_slice(&16u32.to_le_bytes());
        sh[4..8].copy_from_slice(&3u32.to_le_bytes());
        sh[24..32].copy_from_slice(&(str_off as u64).to_le_bytes());
        sh[32..40].copy_from_slice(&(shstr.len() as u64).to_le_bytes());
        sh[48..56].copy_from_slice(&1u64.to_le_bytes());
        d.extend_from_slice(&sh);

        let info = elf::parse(&Source::from_mem(d)).unwrap();
        assert_eq!(info.package_note.as_deref(), Some(r#"{"type":"rpm"}"#));
        assert_eq!(info.debug_link.as_deref(), Some("libfoo.so.debug"));
    }

    #[test]
    fn elf_byte_flips_never_panic() {
        let base = elf64_header();
        for i in 0..base.len() {
            for bit in [0x01u8, 0x80] {
                let mut d = base.clone();
                d[i] ^= bit;
                let _ = elf::parse(&Source::from_mem(d));
            }
        }
    }

    #[test]
    fn parsers_accept_truncated_and_garbage() {
        let heads: [&[u8]; 8] = [
            b"\x7fELF",
            b"MZ",
            b"\xca\xfe\xba\xbe",
            b"PK\x03\x04",
            b"!<ar",
            b"\xcf\xfa\xed\xfe",
            b"\x1f\x8b",
            b"\xed\xab\xee\xdb",
        ];
        let mut state = 0x243f_6a88_85a3_08d3u64;
        let mut rng = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u8
        };
        for head in heads {
            let mut data = head.to_vec();
            while data.len() < 4096 {
                data.push(rng());
            }
            for n in (0..data.len()).step_by(7) {
                let src = Source::from_mem(data[..n].to_vec());
                let _ = elf::parse(&src);
                let _ = pe::parse(&src);
                let _ = macho::parse(&src);
                let _ = zip::parse(&src);
                let _ = archive::inspect_gzip(&src);
                let _ = archive::inspect_tar(&src);
            }
            let src = Source::from_mem(data);
            let sample = src.read(0, 4096).unwrap();
            let _ = magic::detect(&sample, src.len());
        }
    }

    #[test]
    fn expand_paths_recurses_and_skips_symlinked_dirs() {
        let root = std::env::temp_dir().join(format!("forensic-rec-{}", std::process::id()));
        let sub = root.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(root.join("b.txt"), b"b").unwrap();
        fs::write(root.join("a.txt"), b"a").unwrap();
        fs::write(sub.join("c.txt"), b"c").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&root, sub.join("loop")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("a.txt"), sub.join("file-link")).unwrap();
        let got = expand_paths(vec![root.clone()], true, false);
        let names: Vec<String> = got
            .paths
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["a.txt", "b.txt", "c.txt"]);
        #[cfg(unix)]
        {
            assert!(
                got.errors
                    .iter()
                    .any(|(p, e)| p.ends_with("loop") && e == "skipping symlink")
            );
            assert!(
                got.errors
                    .iter()
                    .any(|(p, e)| p.ends_with("file-link") && e == "skipping symlink")
            );
        }
        let flat = expand_paths(vec![root.join("a.txt")], false, false);
        assert_eq!(flat.paths.len(), 1);
        #[cfg(unix)]
        {
            let link = root.join("explicit-link");
            std::os::unix::fs::symlink(root.join("a.txt"), &link).unwrap();
            let explicit = expand_paths(vec![link], true, false);
            assert_eq!(explicit.paths.len(), 1);
            assert!(explicit.errors.is_empty());
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn manifest_paths_stay_within_base() {
        let root = std::env::temp_dir().join(format!(
            "forensic-manifest-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let base = root.join("base");
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("ok.txt"), b"ok").unwrap();
        let outside = root.join("outside.txt");
        fs::write(&outside, b"secret").unwrap();
        let base_canon = fs::canonicalize(&base).unwrap();
        let resolve = |name: &str| {
            resolve_manifest_path(&base, Some(&base_canon), PathBuf::from(name), false)
        };
        assert!(resolve("ok.txt").is_ok());
        assert!(resolve("../outside.txt").is_err());
        assert!(resolve("sub/../../outside.txt").is_err());
        assert!(resolve("/etc/passwd").is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, base.join("link.txt")).unwrap();
            assert!(resolve("link.txt").is_err());
        }
        assert!(resolve_manifest_path(&base, None, PathBuf::from("../outside.txt"), true).is_ok());
        fs::remove_dir_all(&root).unwrap();
    }

    fn test_put_u32(d: &mut [u8], off: usize, v: u32) {
        d[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn test_put_u64(d: &mut [u8], off: usize, v: u64) {
        d[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn elf_version_image(
        dynstr: &[u8],
        verneed: Option<(u64, &[u8])>,
        verdef: Option<(u64, &[u8])>,
    ) -> Vec<u8> {
        let dynstr_off = 320usize;
        let mut sections: Vec<(usize, &[u8])> = vec![(dynstr_off, dynstr)];
        let mut cursor = dynstr_off + dynstr.len();
        let mut tags: Vec<(u64, u64)> = vec![(5, dynstr_off as u64), (10, dynstr.len() as u64)];
        if let Some((count, data)) = verneed {
            cursor = (cursor + 15) & !15;
            sections.push((cursor, data));
            tags.push((0x6fff_fffe, cursor as u64));
            tags.push((0x6fff_ffff, count));
            cursor += data.len();
        }
        if let Some((count, data)) = verdef {
            cursor = (cursor + 15) & !15;
            sections.push((cursor, data));
            tags.push((0x6fff_fffc, cursor as u64));
            tags.push((0x6fff_fffd, count));
            cursor += data.len();
        }
        tags.push((0, 0));
        let mut d = elf64_header();
        d[40..48].copy_from_slice(&0u64.to_le_bytes());
        d[56..58].copy_from_slice(&2u16.to_le_bytes());
        d.resize(cursor, 0);
        for (off, data) in sections {
            d[off..off + data.len()].copy_from_slice(data);
        }
        let file_len = d.len() as u64;
        test_put_u32(&mut d, 64, 1);
        test_put_u32(&mut d, 68, 6);
        test_put_u64(&mut d, 72, 0);
        test_put_u64(&mut d, 80, 0);
        test_put_u64(&mut d, 96, file_len);
        test_put_u32(&mut d, 120, 2);
        test_put_u64(&mut d, 128, 192);
        test_put_u64(&mut d, 152, (tags.len() * 16) as u64);
        for (i, (tag, value)) in tags.iter().enumerate() {
            let off = 192 + i * 16;
            test_put_u64(&mut d, off, *tag);
            test_put_u64(&mut d, off + 8, *value);
        }
        d
    }

    #[test]
    fn elf_version_record_budget_bounds_output() {
        let dynstr = b"\0lib.so\0GLIBC_2.0\0MY_VER\0";
        let aux_base = 4096 * 16;
        let mut vn = vec![0u8; aux_base * 2];
        for i in 0..4096 {
            let off = i * 16;
            vn[off..off + 2].copy_from_slice(&1u16.to_le_bytes());
            vn[off + 2..off + 4].copy_from_slice(&4096u16.to_le_bytes());
            vn[off + 4..off + 8].copy_from_slice(&1u32.to_le_bytes());
            vn[off + 8..off + 12].copy_from_slice(&((aux_base - off) as u32).to_le_bytes());
            vn[off + 12..off + 16].copy_from_slice(&16u32.to_le_bytes());
        }
        for i in 0..4096 {
            let off = aux_base + i * 16;
            vn[off + 8..off + 12].copy_from_slice(&8u32.to_le_bytes());
            vn[off + 12..off + 16].copy_from_slice(&16u32.to_le_bytes());
        }
        let mut vd = vec![0u8; 28];
        vd[6..8].copy_from_slice(&1u16.to_le_bytes());
        vd[12..16].copy_from_slice(&20u32.to_le_bytes());
        vd[16..20].copy_from_slice(&0u32.to_le_bytes());
        vd[20..24].copy_from_slice(&18u32.to_le_bytes());
        vd[24..28].copy_from_slice(&0u32.to_le_bytes());
        let image = elf_version_image(dynstr, Some((4096, &vn)), Some((1, &vd)));
        let info = elf::parse(&Source::from_mem(image)).unwrap();
        assert!(info.lib_versions.len() <= 4);
        assert!(
            info.lib_versions.iter().all(|(lib, vers)| {
                lib == "lib.so" && vers.len() == 1 && vers[0] == "GLIBC_2.0"
            })
        );
        assert!(info.own_versions.is_empty());
    }

    #[test]
    fn elf_verdef_budget_bounds_accumulation() {
        let mut dynstr = vec![0u8];
        let mut names = Vec::with_capacity(4096);
        for i in 0..4096 {
            names.push(dynstr.len() as u32);
            dynstr.extend_from_slice(format!("V{i}").as_bytes());
            dynstr.push(0);
        }
        let stride = 52usize;
        let mut vd = vec![0u8; 4096 * stride];
        for i in 0..4096 {
            let off = i * stride;
            vd[off + 6..off + 8].copy_from_slice(&4u16.to_le_bytes());
            vd[off + 12..off + 16].copy_from_slice(&20u32.to_le_bytes());
            vd[off + 16..off + 20].copy_from_slice(&(stride as u32).to_le_bytes());
            for j in 0..4 {
                let aoff = off + 20 + j * 8;
                vd[aoff..aoff + 4].copy_from_slice(&names[i].to_le_bytes());
                vd[aoff + 4..aoff + 8].copy_from_slice(&8u32.to_le_bytes());
            }
        }
        let image = elf_version_image(&dynstr, None, Some((4096, &vd)));
        let info = elf::parse(&Source::from_mem(image)).unwrap();
        assert!(!info.own_versions.is_empty());
        assert!(info.own_versions.len() <= 3300);
        assert!(info.own_versions.contains(&"V0".to_string()));
    }

    #[test]
    fn elf_huge_header_offsets_do_not_panic() {
        let mut d = elf64_header();
        d[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        let _ = elf::parse(&Source::from_mem(d));

        let mut d = elf64_header();
        d[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        d[60..62].copy_from_slice(&2u16.to_le_bytes());
        d.resize(192, 0);
        let _ = elf::parse(&Source::from_mem(d));
    }

    #[test]
    fn strings_parallel_matches_sequential() {
        let path =
            std::env::temp_dir().join(format!("forensic-strings-{}.bin", std::process::id()));
        let mut data: Vec<u8> = Vec::new();
        let filler = b"needle-string-that-crosses-the-1mb-chunk-boundary-ABCDEF";
        let mut i = 0usize;
        while data.len() < (9 << 20) {
            match i % 5 {
                0 => data.extend_from_slice(filler),
                1 => data.extend_from_slice(&[0, 1, 2, 0xff]),
                2 => data.extend(std::iter::repeat_n(b'A', 200_000)),
                3 => data.extend_from_slice("caf\u{e9}-\u{fc}ber".as_bytes()),
                _ => data.extend_from_slice(b"tab\tsep aa"),
            }
            data.push(0);
            i += 1;
        }
        for unit in [0x0041u16, 0x0042, 0x0043, 0x0044, 0x0045, 0x0000] {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(&path, &data).unwrap();
        let src = Source::open(&path).unwrap();
        assert!(src.is_file_backed());
        let len = src.len();

        for (min_len, offsets, utf8, utf16) in [
            (4usize, false, false, None),
            (4, true, false, None),
            (10, true, true, None),
            (2, false, true, Some(false)),
            (3, true, false, Some(true)),
        ] {
            let mut seq = Vec::new();
            strings_scan_reader(
                fs::File::open(&path).unwrap(),
                min_len,
                offsets,
                utf8,
                utf16,
                DEFAULT_MAX_STRING,
                |line| seq.push(line),
            )
            .unwrap();
            let par =
                strings_scan_parallel(&src, len, min_len, offsets, utf8, utf16, DEFAULT_MAX_STRING)
                    .unwrap();
            assert_eq!(
                par, seq,
                "min_len={min_len} offsets={offsets} utf8={utf8} utf16={utf16:?}"
            );
        }
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn manifest_parser_accepts_common_formats() {
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let (algo, got, path) = parse_manifest_line(&format!("sha256  {digest}  a b"))
            .unwrap()
            .unwrap();
        assert_eq!(algo, Algo::Sha256);
        assert_eq!(got, digest);
        assert_eq!(path.to_string_lossy(), "a b");

        let (algo, got, path) = parse_manifest_line(&format!("{digest} *a b"))
            .unwrap()
            .unwrap();
        assert_eq!(algo, Algo::Sha256);
        assert_eq!(got, digest);
        assert_eq!(path.to_string_lossy(), "a b");

        let (_, _, path) = parse_manifest_line(&format!("{digest}\ta b"))
            .unwrap()
            .unwrap();
        assert_eq!(path.to_string_lossy(), "a b");

        let (_, _, path) = parse_manifest_line(&format!("{digest}   leading"))
            .unwrap()
            .unwrap();
        assert_eq!(path.to_string_lossy(), " leading");

        assert!(
            parse_manifest_line(
                "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz  x"
            )
            .is_err()
        );
    }

    #[test]
    fn manifest_reader_reads_regular_files_and_rejects_devices() {
        let path = std::env::temp_dir().join(format!("forensic-manifest-{}", std::process::id()));
        fs::write(&path, b"abc\n").unwrap();
        assert_eq!(read_manifest_bytes(&path).unwrap(), b"abc\n");
        fs::remove_file(&path).unwrap();
        #[cfg(unix)]
        assert!(
            read_manifest_bytes(Path::new("/dev/null"))
                .unwrap_err()
                .contains("not a regular file")
        );
    }

    #[test]
    fn manifest_paths_escape_and_round_trip() {
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        for name in ["a\nb", "a\tb", "a\\b", "a\rb", "a\x1bb"] {
            let path = PathBuf::from(name);
            let (encoded, escaped) = manifest_name(&path);
            assert!(escaped);
            for line in [
                format!("\\sha256  {digest}  {encoded}"),
                format!("\\{digest}  {encoded}"),
            ] {
                let (_, _, got) = parse_manifest_line(&line).unwrap().unwrap();
                assert_eq!(got, path);
            }
        }
        let (_, _, raw) = parse_manifest_line(&format!("{digest}  a\\b"))
            .unwrap()
            .unwrap();
        assert_eq!(raw.to_string_lossy(), "a\\b");
    }

    #[cfg(unix)]
    #[test]
    fn manifest_non_utf8_path_round_trips() {
        use std::os::unix::ffi::OsStringExt;
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let path = PathBuf::from(OsString::from_vec(b"a\xffb".to_vec()));
        let (encoded, escaped) = manifest_name(&path);
        assert!(escaped);
        assert!(encoded.is_ascii());
        let line = format!("\\sha256  {digest}  {encoded}");
        let (_, _, got) = parse_manifest_line(&line).unwrap().unwrap();
        assert_eq!(got, path);

        let mut raw = format!("{digest}  ").into_bytes();
        raw.extend_from_slice(b"a\xffb");
        let (_, _, got) = parse_manifest_line_bytes(&raw).unwrap().unwrap();
        assert_eq!(got, path);
    }

    #[test]
    fn mode_string_handles_special_bits_and_directories() {
        assert_eq!(util::mode_string(0o104755, "file"), "-rwsr-xr-x");
        assert_eq!(util::mode_string(0o102755, "file"), "-rwxr-sr-x");
        assert_eq!(util::mode_string(0o041777, "directory"), "drwxrwxrwt");
        assert_eq!(util::mode_string(0o100644, "file"), "-rw-r--r--");
    }

    #[test]
    fn clean_escapes_terminal_controls() {
        assert_eq!(util::clean("a\nb\t\x1bc\x7f"), "a\\nb\\t\\x1bc\\x7f");
    }

    #[test]
    fn max_read_caps_structure_but_not_hashing() {
        let path = std::env::temp_dir().join(format!("forensic-cap-{}", std::process::id()));
        let mut data = elf64_header();
        data.resize(1024, 0);
        fs::write(&path, &data).unwrap();
        let algos = [Algo::Sha256];
        let a = build_analysis(&path, &algos, false, 0, false).unwrap();
        assert_eq!(a.size, 1024);
        assert!(matches!(a.format, FormatData::None));
        let (_, want) = scan::scan_hashes(&path, &algos).unwrap();
        assert_eq!(a.hashes, want);
        assert!(a.notes.iter().any(|n| n.contains("max read")));
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn strings_keeps_runs_longer_than_64k() {
        let path = std::env::temp_dir().join(format!("forensic-long-{}", std::process::id()));
        fs::write(&path, vec![b'A'; 70_000]).unwrap();
        let mut lines = Vec::new();
        strings_scan_reader(
            fs::File::open(&path).unwrap(),
            4,
            false,
            false,
            None,
            DEFAULT_MAX_STRING,
            |line| lines.push(line),
        )
        .unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].len(), 70_000);
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn brief_lists_every_hash() {
        let path = std::env::temp_dir().join(format!("forensic-brief-{}", std::process::id()));
        fs::write(&path, b"hello").unwrap();
        let a = build_analysis(&path, &Algo::all(), false, source::MAX_READ, false).unwrap();
        let brief = report::brief(&a);
        for algo in Algo::all() {
            assert!(
                brief.contains(algo.name()),
                "missing {} in {brief}",
                algo.name()
            );
        }
        fs::remove_file(&path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_paths_are_analyzed() {
        use std::os::unix::ffi::OsStringExt;
        let name = OsString::from_vec(b"forensic-nonutf8-\xff".to_vec());
        let path = std::env::temp_dir().join(name);
        fs::write(&path, b"hello").unwrap();
        let a = build_analysis(&path, &[Algo::Sha256], false, source::MAX_READ, false).unwrap();
        assert_eq!(a.size, 5);
        assert_eq!(a.hashes.len(), 1);
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn end_to_end_text_report() {
        let path = std::env::temp_dir().join(format!("forensic-test-{}.txt", std::process::id()));
        fs::write(&path, b"hello world\n").unwrap();
        let a = build_analysis(&path, &[], false, source::MAX_READ, false).unwrap();
        let human = report::human(&a);
        let json = report::json(&a);
        let brief = report::brief(&a);
        assert!(human.contains("path"));
        assert!(json.contains("\"path\""));
        assert!(brief.contains("hello world") || brief.contains("text"));
        assert!(report::json_array(std::slice::from_ref(&a)).contains('['));
        fs::remove_file(&path).unwrap();
    }
}
