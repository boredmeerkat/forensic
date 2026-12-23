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

use crate::util::{find_sub, u32le};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Elf,
    Pe,
    MachO,
    MachOFat,
    JavaClass,
    Zip,
    Ar,
    Deb,
    Rpm,
    Tar,
    Gzip,
    Xz,
    Zstd,
    Bzip2,
    SevenZip,
    Rar,
    Squashfs,
    Iso,
    Dmg,
    Qcow,
    Vmdk,
    Ext,
    Ntfs,
    Fat,
    Sqlite,
    Wasm,
    Pdf,
    Png,
    Jpeg,
    Gif,
    Bmp,
    Tiff,
    Ico,
    Lz4,
    Lzip,
    LuaBytecode(u8),
    PythonBytecode(u16),
    DosMz,
    Coff,
    Text(TextKind),
    Binary,
    Empty,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TextKind {
    Plain,
    Script,
    Json,
    Xml,
    Html,
    Csv,
}

pub struct Magic {
    pub format: Format,
    pub description: String,
    pub mime: String,
}

pub fn detect(sample: &[u8], len: u64) -> Magic {
    let len = len.max(sample.len() as u64);
    if len == 0 {
        return Magic {
            format: Format::Empty,
            description: "empty file".into(),
            mime: "inode/x-empty".into(),
        };
    }
    if sample.starts_with(b"\x7fELF") {
        return fmt(
            Format::Elf,
            "ELF executable object",
            "application/x-executable",
        );
    }
    if sample.starts_with(b"MZ") {
        if sample.len() >= 0x40 {
            let off = u32le(sample, 0x3c) as usize;
            if off + 4 <= sample.len() && &sample[off..off + 4] == b"PE\0\0" {
                return fmt(
                    Format::Pe,
                    "PE (Windows) executable",
                    "application/vnd.microsoft.portable-executable",
                );
            }
        }
        return fmt(Format::DosMz, "DOS MZ executable", "application/x-dosexec");
    }
    if sample.len() >= 4 {
        if sample.starts_with(b"\x1f\x8b") {
            return fmt(Format::Gzip, "gzip compressed data", "application/gzip");
        }
        if sample.starts_with(b"BZh") {
            return fmt(
                Format::Bzip2,
                "bzip2 compressed data",
                "application/x-bzip2",
            );
        }
        if sample.starts_with(b"\xff\xd8\xff") {
            return fmt(Format::Jpeg, "JPEG image", "image/jpeg");
        }
        if sample.starts_with(b"BM") {
            return fmt(Format::Bmp, "BMP image", "image/bmp");
        }
        if sample.starts_with(b"7z\xbc\xaf\x27\x1c") {
            return fmt(
                Format::SevenZip,
                "7-Zip archive",
                "application/x-7z-compressed",
            );
        }
        if sample.starts_with(b"ustar") {
            return fmt(Format::Tar, "tar archive", "application/x-tar");
        }
        let m32be = u32::from_be_bytes([sample[0], sample[1], sample[2], sample[3]]);
        let m32le = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
        match m32le {
            0xfeed_face | 0xfeed_facf | 0xcefa_edfe | 0xcffa_edfe => {
                return fmt(Format::MachO, "Mach-O object", "application/x-mach-binary");
            }
            _ => {}
        }
        match m32be {
            0xcafe_babe | 0xcafe_babf => {
                if plausible_fat_macho(sample) {
                    return fmt(
                        Format::MachOFat,
                        "Mach-O universal binary",
                        "application/x-mach-binary",
                    );
                }
                return detect_java(sample);
            }
            0x0064_8665 => {
                return fmt(
                    Format::Ext,
                    "ext filesystem image",
                    "application/octet-stream",
                );
            }
            0x5351_5348 => {
                return fmt(
                    Format::Squashfs,
                    "SquashFS filesystem image",
                    "application/octet-stream",
                );
            }
            _ => {}
        }
        match &sample[..4] {
            b"\xca\xfe\xba\xbe" => return detect_java(sample),
            b"!<ar" => {
                if sample.len() > 8 && sample[8..].starts_with(b"debian-b") {
                    return fmt(
                        Format::Deb,
                        "Debian package",
                        "application/vnd.debian.binary-package",
                    );
                }
                return fmt(
                    Format::Ar,
                    "ar archive (static library / package)",
                    "application/x-archive",
                );
            }
            b"PK\x03\x04" | b"PK\x05\x06" | b"PK\x07\x08" => {
                return fmt(Format::Zip, "ZIP archive", "application/zip");
            }
            b"\xed\xab\xee\xdb" => return fmt(Format::Rpm, "RPM package", "application/x-rpm"),
            b"\xfd7zX" => return fmt(Format::Xz, "XZ compressed data", "application/x-xz"),
            b"\x28\xb5\x2f\xfd" => {
                return fmt(
                    Format::Zstd,
                    "Zstandard compressed data",
                    "application/zstd",
                );
            }
            b"Rar!" => return fmt(Format::Rar, "RAR archive", "application/vnd.rar"),
            b"\x04\x22\x4d\x18" => {
                return fmt(
                    Format::Lz4,
                    "LZ4 compressed data",
                    "application/octet-stream",
                );
            }
            b"LZIP" => return fmt(Format::Lzip, "lzip compressed data", "application/lzip"),
            b"\x89PNG" => return fmt(Format::Png, "PNG image", "image/png"),
            b"GIF8" => return fmt(Format::Gif, "GIF image", "image/gif"),
            b"II*\0" | b"MM\0*" => return fmt(Format::Tiff, "TIFF image", "image/tiff"),
            b"\0\0\x01\0" => return fmt(Format::Ico, "ICO icon", "image/x-icon"),
            b"qoif" => return fmt(Format::Binary, "QOI image", "image/qoi"),
            b"%PDF" => return fmt(Format::Pdf, "PDF document", "application/pdf"),
            b"\0asm" => {
                let version = if sample.len() >= 8 {
                    u32le(sample, 4)
                } else {
                    0
                };
                return fmt(
                    Format::Wasm,
                    &format!("WebAssembly module (version {version})"),
                    "application/wasm",
                );
            }
            b"QFI\xfb" => return fmt(Format::Qcow, "QEMU QCOW image", "application/octet-stream"),
            b"KDMV" => {
                return fmt(
                    Format::Vmdk,
                    "VMware VMDK image",
                    "application/octet-stream",
                );
            }
            b"hsqs" => {
                return fmt(
                    Format::Squashfs,
                    "SquashFS filesystem image",
                    "application/octet-stream",
                );
            }
            b"\x45\x3d\x23\x21" => {
                return fmt(
                    Format::Binary,
                    "VHDX virtual disk",
                    "application/octet-stream",
                );
            }
            b"\x1bLua" => {
                let v = sample.get(4).copied().unwrap_or(0);
                return fmt(
                    Format::LuaBytecode(v),
                    &format!("Lua {}.{} bytecode", 5, v.wrapping_sub(0x50)),
                    "application/x-lua-bytecode",
                );
            }
            _ => {}
        }
    }
    if sample.len() >= 264 && &sample[257..262] == b"ustar" {
        return fmt(Format::Tar, "tar archive", "application/x-tar");
    }
    if sample.ends_with(b"koly") {
        return fmt(
            Format::Dmg,
            "Apple disk image",
            "application/x-apple-diskimage",
        );
    }
    if sample.starts_with(b"SQLite format 3\0") {
        return fmt(Format::Sqlite, "SQLite database", "application/vnd.sqlite3");
    }
    if len > 0x8000 {
        if let Some(off) = find_sub(sample, b"CD001") {
            if (0x7ff8..=0x80b0).contains(&off) {
                return fmt(
                    Format::Iso,
                    "ISO 9660 filesystem image",
                    "application/x-iso9660-image",
                );
            }
        }
    }
    if sample.len() >= 8 && &sample[3..7] == b"NTFS" {
        return fmt(
            Format::Ntfs,
            "NTFS filesystem image",
            "application/octet-stream",
        );
    }
    if len >= 512 && sample.len() >= 90 {
        if sample[54..59] == *b"FAT12" || sample[54..59] == *b"FAT16" {
            return fmt(
                Format::Fat,
                "FAT filesystem image",
                "application/octet-stream",
            );
        }
        if sample[82..87] == *b"FAT32" {
            return fmt(
                Format::Fat,
                "FAT filesystem image",
                "application/octet-stream",
            );
        }
    }
    if sample.len() >= 4 && &sample[..4] == b"\x7fELF" {
        return fmt(Format::Elf, "ELF object", "application/x-executable");
    }
    if len >= 2 && sample.len() >= 2 && is_pyc(sample) {
        return fmt(
            Format::PythonBytecode(u16::from_le_bytes([sample[0], sample[1]])),
            "Python bytecode",
            "application/x-python-code",
        );
    }
    if sample.starts_with(b"COFF") || looks_like_coff(sample) {
        return fmt(Format::Coff, "COFF object", "application/x-object");
    }
    detect_text(sample, len)
}

pub fn detect_trailer(tail: &[u8]) -> Option<Magic> {
    if tail.len() >= 4 && &tail[tail.len() - 4..] == b"koly" {
        return Some(fmt(
            Format::Dmg,
            "Apple disk image",
            "application/x-apple-diskimage",
        ));
    }
    None
}

fn fmt(format: Format, description: &str, mime: &str) -> Magic {
    Magic {
        format,
        description: description.to_string(),
        mime: mime.to_string(),
    }
}

fn detect_java(sample: &[u8]) -> Magic {
    if sample.len() < 8 {
        return fmt(Format::JavaClass, "Java class file", "application/java-vm");
    }
    let major = u16::from_be_bytes([sample[6], sample[7]]);
    let v = java_class_version(major);
    let desc = match v {
        Some(name) => format!("Java class file ({name}, major {major})"),
        None => format!("Java class file (major {major})"),
    };
    fmt(Format::JavaClass, &desc, "application/java-vm")
}

pub fn java_class_version(major: u16) -> Option<&'static str> {
    Some(match major {
        45 => "Java 1.1",
        46 => "Java 1.2",
        47 => "Java 1.3",
        48 => "Java 1.4",
        49 => "Java 5",
        50 => "Java 6",
        51 => "Java 7",
        52 => "Java 8",
        53 => "Java 9",
        54 => "Java 10",
        55 => "Java 11",
        56 => "Java 12",
        57 => "Java 13",
        58 => "Java 14",
        59 => "Java 15",
        60 => "Java 16",
        61 => "Java 17",
        62 => "Java 18",
        63 => "Java 19",
        64 => "Java 20",
        65 => "Java 21",
        66 => "Java 22",
        67 => "Java 23",
        68 => "Java 24",
        69 => "Java 25",
        _ => return None,
    })
}

fn is_pyc(sample: &[u8]) -> bool {
    if sample.len() < 4 || &sample[2..4] != b"\r\n" {
        return false;
    }
    let magic = u16::from_le_bytes([sample[0], sample[1]]);
    python_version_for_magic(magic).is_some()
}

pub fn python_version_for_magic(magic: u16) -> Option<&'static str> {
    Some(match magic {
        62211 => "2.7",
        62161 | 62171 => "2.6",
        62061 | 62071 | 62081 | 62091 | 62092 => "2.5",
        62041 | 62051 => "2.4",
        3111..=3130 => "3.0",
        3131..=3140 => "3.0",
        3141..=3159 => "3.1",
        3160..=3189 => "3.2",
        3190..=3249 => "3.3",
        3250..=3319 => "3.4",
        3320..=3359 => "3.5",
        3360..=3389 => "3.6",
        3390..=3399 => "3.7",
        3400..=3419 => "3.8",
        3420..=3429 => "3.9",
        3430..=3449 => "3.10",
        3450..=3499 => "3.11",
        3500..=3549 => "3.12",
        3550..=3599 => "3.13",
        3600..=3649 => "3.14",
        3650..=3699 => "3.15",
        _ => return None,
    })
}

fn plausible_fat_macho(sample: &[u8]) -> bool {
    if sample.len() < 8 {
        return false;
    }
    let magic = u32::from_be_bytes([sample[0], sample[1], sample[2], sample[3]]);
    let entry_size = if magic == 0xcafe_babf { 32 } else { 20 };
    let nfat = u32::from_be_bytes([sample[4], sample[5], sample[6], sample[7]]) as usize;
    if !(1..=64).contains(&nfat) || sample.len() < 8 + entry_size * nfat {
        return false;
    }
    (0..nfat).all(|i| {
        let b = &sample[8 + i * entry_size..];
        let cputype = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        matches!(
            cputype,
            7 | 12 | 18 | 0x0100_0007 | 0x0100_000c | 0x0100_0012
        )
    })
}

fn looks_like_coff(sample: &[u8]) -> bool {
    if sample.len() < 20 {
        return false;
    }
    let machine = u16::from_le_bytes([sample[0], sample[1]]);
    matches!(machine, 0x014c | 0x8664 | 0x01c0 | 0xaa64 | 0x01c4)
}

fn detect_text(sample: &[u8], len: u64) -> Magic {
    let scan = &sample[..sample.len().min(65536)];
    let nuls = scan.iter().filter(|&&b| b == 0).count();
    let printable = scan
        .iter()
        .filter(|&&b| {
            crate::util::is_printable_ascii(b)
                || b >= 0x80
                || b == b'\n'
                || b == b'\r'
                || b == b'\t'
        })
        .count();
    let looks_text = scan.len() >= 4
        && nuls == 0
        && printable * 100 / scan.len().max(1) >= 95
        && std::str::from_utf8(scan).is_ok();
    if !looks_text {
        return fmt(Format::Binary, "data", "application/octet-stream");
    }
    if scan.starts_with(b"#!") {
        let line = scan.split(|&b| b == b'\n').next().unwrap_or(scan);
        let interp = String::from_utf8_lossy(&line[2..]).trim().to_string();
        return fmt(
            Format::Text(TextKind::Script),
            &format!("script ({})", crate::util::clean(&interp)),
            "text/x-script",
        );
    }
    let head = String::from_utf8_lossy(&scan[..scan.len().min(512)]);
    let trimmed = head.trim_start();
    if trimmed.starts_with("<?xml") {
        return fmt(
            Format::Text(TextKind::Xml),
            "XML document",
            "application/xml",
        );
    }
    if trimmed.starts_with("<!doctype html")
        || trimmed.starts_with("<!DOCTYPE html")
        || trimmed.starts_with("<html")
    {
        return fmt(Format::Text(TextKind::Html), "HTML document", "text/html");
    }
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && json_valid(scan, (scan.len() as u64) < len)
    {
        return fmt(
            Format::Text(TextKind::Json),
            "JSON document",
            "application/json",
        );
    }
    let first = scan.split(|&b| b == b'\n').next().unwrap_or(scan);
    if first.contains(&b',')
        && scan
            .split(|&b| b == b'\n')
            .take(4)
            .all(|l| l.contains(&b','))
    {
        return fmt(Format::Text(TextKind::Csv), "CSV text", "text/csv");
    }
    fmt(Format::Text(TextKind::Plain), "text", "text/plain")
}

const MAX_JSON_DEPTH: usize = 128;

fn json_valid(scan: &[u8], allow_eof: bool) -> bool {
    let mut parser = JsonParser {
        bytes: scan,
        pos: 0,
    };
    parser.skip_ws();
    match parser.value(0) {
        Some(true) => {
            parser.skip_ws();
            parser.pos == scan.len()
        }
        Some(false) => allow_eof,
        None => false,
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Option<bool> {
        if depth >= MAX_JSON_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.bytes.get(self.pos).copied()? {
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => self.string(),
            b't' => self.literal(b"true"),
            b'f' => self.literal(b"false"),
            b'n' => self.literal(b"null"),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn literal(&mut self, literal: &[u8]) -> Option<bool> {
        let end = self.pos + literal.len();
        if end > self.bytes.len() {
            let rest = &self.bytes[self.pos..];
            if rest.iter().zip(literal).all(|(a, b)| a == b) {
                self.pos = self.bytes.len();
                Some(false)
            } else {
                None
            }
        } else if &self.bytes[self.pos..end] == literal {
            self.pos = end;
            Some(true)
        } else {
            None
        }
    }

    fn number(&mut self) -> Option<bool> {
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
            if self.pos == self.bytes.len() {
                return Some(false);
            }
        }
        match self.bytes.get(self.pos).copied()? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                self.pos += 1;
                while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if self.pos == self.bytes.len() {
                return Some(false);
            }
            if !self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return None;
            }
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if self.pos == self.bytes.len() {
                return Some(false);
            }
            if !self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return None;
            }
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        Some(true)
    }

    fn string(&mut self) -> Option<bool> {
        self.pos += 1;
        while let Some(&c) = self.bytes.get(self.pos) {
            self.pos += 1;
            match c {
                b'"' => return Some(true),
                b'\\' => {
                    let Some(&escaped) = self.bytes.get(self.pos) else {
                        return Some(false);
                    };
                    self.pos += 1;
                    match escaped {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            for _ in 0..4 {
                                let Some(&hex) = self.bytes.get(self.pos) else {
                                    return Some(false);
                                };
                                if !hex.is_ascii_hexdigit() {
                                    return None;
                                }
                                self.pos += 1;
                            }
                        }
                        _ => return None,
                    }
                }
                c if c < 0x20 => return None,
                _ => {}
            }
        }
        Some(false)
    }

    fn array(&mut self, depth: usize) -> Option<bool> {
        self.pos += 1;
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Some(true);
        }
        loop {
            match self.value(depth + 1)? {
                true => {}
                false => return Some(false),
            }
            self.skip_ws();
            match self.bytes.get(self.pos).copied() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.pos == self.bytes.len() {
                        return Some(false);
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Some(true);
                }
                None => return Some(false),
                _ => return None,
            }
        }
    }

    fn object(&mut self, depth: usize) -> Option<bool> {
        self.pos += 1;
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Some(true);
        }
        loop {
            match self.bytes.get(self.pos) {
                Some(b'"') => {}
                Some(_) => return None,
                None => return Some(false),
            }
            match self.string()? {
                true => {}
                false => return Some(false),
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b':') => self.pos += 1,
                Some(_) => return None,
                None => return Some(false),
            }
            match self.value(depth + 1)? {
                true => {}
                false => return Some(false),
            }
            self.skip_ws();
            match self.bytes.get(self.pos).copied() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.pos == self.bytes.len() {
                        return Some(false);
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Some(true);
                }
                None => return Some(false),
                _ => return None,
            }
        }
    }
}

pub fn script_interpreter(interp_line: &str) -> (String, Option<String>) {
    let tokens: Vec<&str> = interp_line.split_whitespace().collect();
    if tokens.is_empty() {
        return (String::new(), None);
    }
    let mut name = tokens[0]
        .rsplit('/')
        .next()
        .unwrap_or(tokens[0])
        .to_string();
    if name == "env" {
        if let Some(next) = tokens.get(1) {
            name = next.rsplit('/').next().unwrap_or(next).to_string();
        }
    }
    let version = extract_interp_version(&name);
    (name, version)
}

pub fn extract_interp_version(name: &str) -> Option<String> {
    let digits: String = name
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if digits.is_empty() {
        None
    } else {
        Some(digits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonempty_sample_overrides_zero_length() {
        let m = detect(b"Linux version 7.2\n", 0);
        assert_eq!(m.format, Format::Text(TextKind::Plain));
        assert_eq!(detect(b"", 0).format, Format::Empty);
    }

    #[test]
    fn short_java_magic_is_class() {
        let m = detect(b"\xca\xfe\xba\xbe", 4);
        assert_eq!(m.format, Format::JavaClass);
    }

    #[test]
    fn java8_class_not_mistaken_for_fat_macho() {
        let mut d = b"\xca\xfe\xba\xbe\x00\x00\x00\x34".to_vec();
        d.extend_from_slice(&3u16.to_be_bytes());
        d.extend_from_slice(&[1, 0, 9]);
        d.resize(2048, 0);
        let m = detect(&d, d.len() as u64);
        assert_eq!(m.format, Format::JavaClass);
    }

    #[test]
    fn fat_macho_with_arch_table_detected() {
        let mut d = b"\xca\xfe\xba\xbe\x00\x00\x00\x02".to_vec();
        for cpu in [0x0100_0007u32, 0x0100_000c] {
            d.extend_from_slice(&cpu.to_be_bytes());
            d.extend_from_slice(&0u32.to_be_bytes());
            d.extend_from_slice(&4096u32.to_be_bytes());
            d.extend_from_slice(&0u32.to_be_bytes());
            d.extend_from_slice(&64u32.to_be_bytes());
        }
        let m = detect(&d, d.len() as u64);
        assert_eq!(m.format, Format::MachOFat);
    }

    #[test]
    fn ntfs_oem_field() {
        let mut d = vec![0u8; 32];
        d[3..7].copy_from_slice(b"NTFS");
        assert_eq!(detect(&d, 32).format, Format::Ntfs);
        let m = detect(b"\x00\x00\x00NT", 4);
        assert_ne!(m.format, Format::Ntfs);
    }

    #[test]
    fn dmg_koly_trailer() {
        let mut d = vec![0u8; 512];
        d[508..512].copy_from_slice(b"koly");
        assert_eq!(detect(&d, 512).format, Format::Dmg);
        assert_eq!(detect_trailer(&d[..]).unwrap().format, Format::Dmg);
        assert!(detect_trailer(b"not a disk image").is_none());
    }

    #[test]
    fn deeply_nested_json_does_not_overflow() {
        let deep_array = vec![b'['; 64 * 1024];
        assert_ne!(
            detect(&deep_array, deep_array.len() as u64).format,
            Format::Text(TextKind::Json)
        );
        let deep_object = vec![b'{'; 64 * 1024];
        assert_ne!(
            detect(&deep_object, deep_object.len() as u64).format,
            Format::Text(TextKind::Json)
        );
    }

    #[test]
    fn json_requires_json_syntax() {
        let valid = br#"{"a": [1, true, null], "b": "x\u0041"}"#;
        assert_eq!(
            detect(valid, valid.len() as u64).format,
            Format::Text(TextKind::Json)
        );
        for invalid in [
            b"[section]\nkey=value\n".as_slice(),
            b"[a]\nb = 1\n".as_slice(),
            b"[not, json, ...]".as_slice(),
        ] {
            assert_ne!(
                detect(invalid, invalid.len() as u64).format,
                Format::Text(TextKind::Json)
            );
        }
    }

    #[test]
    fn archives_and_compression() {
        assert_eq!(detect(b"\x1f\x8b\x08\x00", 4).format, Format::Gzip);
        assert_eq!(detect(b"PK\x03\x04", 4).format, Format::Zip);
        let mut tar = vec![0u8; 512];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(detect(&tar, 512).format, Format::Tar);
    }

    #[test]
    fn truncated_magics_never_panic() {
        let heads: [&[u8]; 12] = [
            b"\x7fELF",
            b"MZ",
            b"\xca\xfe\xba\xbe",
            b"PK\x03\x04",
            b"\x1f\x8b",
            b"!<ar",
            b"7z\xbc\xaf\x27\x1c",
            b"\xfd7zX",
            b"\x89PNG",
            b"%PDF",
            b"ustar",
            b"\x1bLua",
        ];
        for h in heads {
            for n in 0..=h.len() {
                let _ = detect(&h[..n], n as u64);
            }
        }
    }
}
