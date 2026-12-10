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

use crate::hash;
use crate::source::Source;
use crate::util::{path_warning, u16le, u32le};
use crate::zip;

pub const INSPECT_CAP: u64 = 64 << 20;
const MAX_ENTRIES: usize = 500;

pub struct GzipInfo {
    pub mtime: u32,
    pub name: Option<String>,
    pub comment: Option<String>,
    pub os: u8,
    pub crc32: Option<String>,
    pub crc_ok: Option<bool>,
    pub isize: Option<u32>,
    pub isize_ok: Option<bool>,
    pub comp_len: u64,
    pub members: usize,
    pub total_uncompressed: u64,
}

pub struct TarEntry {
    pub name: String,
    pub link: Option<String>,
    pub size: u64,
    pub mode: u32,
    pub mtime: u64,
    pub kind: char,
}

pub struct ArchiveReport {
    pub kind: &'static str,
    pub gzip: Option<GzipInfo>,
    pub entries: Vec<TarEntry>,
    pub total_entries: usize,
    pub truncated: bool,
    pub notes: Vec<String>,
}

type GzipHeader = (u32, Option<String>, Option<String>, u8, u64);

fn gzip_header(src: &Source, start: u64) -> Result<GzipHeader, String> {
    let head = src.read(start, 10).map_err(|e| e.to_string())?;
    if head.len() < 10 || head[0] != 0x1f || head[1] != 0x8b || head[2] != 8 {
        return Err("not a gzip stream".into());
    }
    let flg = head[3];
    let mut off = start + 10;
    if flg & 4 != 0 {
        let x = src.read(off, 2).map_err(|e| e.to_string())?;
        if x.len() < 2 {
            return Err("truncated gzip header".into());
        }
        off += 2 + u16le(&x, 0) as u64;
    }
    let name = if flg & 8 != 0 {
        read_cstr(src, &mut off)?
    } else {
        None
    };
    let comment = if flg & 16 != 0 {
        read_cstr(src, &mut off)?
    } else {
        None
    };
    if flg & 2 != 0 {
        off += 2;
    }
    if off >= src.len() {
        return Err("truncated gzip stream".into());
    }
    Ok((u32le(&head, 4), name, comment, head[9], off))
}

#[allow(dead_code)]
pub fn inspect_gzip(src: &Source) -> Result<ArchiveReport, String> {
    inspect_gzip_with(src, false)
}

pub fn inspect_gzip_with(src: &Source, list_all: bool) -> Result<ArchiveReport, String> {
    const MAX_MEMBERS: usize = 32;
    let max_entries = if list_all { usize::MAX } else { MAX_ENTRIES };
    let (mtime, name, comment, os, mut data_off) = gzip_header(src, 0)?;
    let mut notes = Vec::new();
    let mut truncated = false;
    let mut gzip = GzipInfo {
        mtime,
        name,
        comment,
        os,
        crc32: None,
        crc_ok: None,
        isize: None,
        isize_ok: None,
        comp_len: 0,
        members: 0,
        total_uncompressed: 0,
    };
    let mut entries = Vec::new();
    let mut total_entries = 0usize;
    let mut kind = "gzip";
    let mut crc_all = true;
    let mut isize_all = true;
    let mut verified = 0usize;
    let mut remaining = INSPECT_CAP;
    while gzip.members < MAX_MEMBERS && remaining > 0 && data_off < src.len() {
        if gzip.members > 0 {
            match src.read(data_off, 2) {
                Ok(m) if m.len() == 2 && m[0] == 0x1f && m[1] == 0x8b => {}
                _ => break,
            }
            match gzip_header(src, data_off) {
                Ok((_, _, _, _, next)) => data_off = next,
                Err(_) => break,
            }
        }
        let want = (src.len() - data_off).min(remaining);
        let comp = src.read(data_off, want).map_err(|e| e.to_string())?;
        match zip::inflate_partial(&comp, remaining as usize) {
            Ok((out, consumed, complete)) => {
                let first = gzip.members == 0;
                gzip.members += 1;
                gzip.comp_len += consumed as u64;
                gzip.total_uncompressed += out.len() as u64;
                remaining = remaining.saturating_sub(out.len() as u64);
                if !complete {
                    truncated = true;
                    notes.push("payload stopped at inspection cap".into());
                    break;
                }
                verified += 1;
                let mut crc_ok = false;
                let mut isize_ok = false;
                if let Ok(t) = src.read(data_off + consumed as u64, 8)
                    && t.len() == 8
                {
                    let exp_crc = u32le(&t, 0);
                    let exp_isize = u32le(&t, 4);
                    crc_ok = hash::crc32(&out) == exp_crc;
                    isize_ok = out.len() as u32 == exp_isize;
                    if first {
                        gzip.crc32 = Some(format!("{exp_crc:08x}"));
                        gzip.isize = Some(exp_isize);
                    }
                }
                crc_all &= crc_ok;
                isize_all &= isize_ok;
                if first && looks_tar(&out) {
                    kind = "gzip + tar";
                    let (e, total, t, mut tar_notes) = parse_tar_with(&out, max_entries);
                    entries = e;
                    total_entries = total;
                    truncated |= t;
                    notes.append(&mut tar_notes);
                }
                data_off += consumed as u64 + 8;
            }
            Err(e) => {
                notes.push(format!("payload not decompressed: {e}"));
                break;
            }
        }
    }
    if verified > 0 {
        gzip.crc_ok = Some(crc_all);
        gzip.isize_ok = Some(isize_all);
    }
    if gzip.members == MAX_MEMBERS {
        notes.push("member count truncated".into());
        truncated = true;
    }

    Ok(ArchiveReport {
        kind,
        gzip: Some(gzip),
        entries,
        total_entries,
        truncated,
        notes,
    })
}

#[allow(dead_code)]
pub fn inspect_tar(src: &Source) -> ArchiveReport {
    inspect_tar_with(src, false)
}

pub fn inspect_tar_with(src: &Source, list_all: bool) -> ArchiveReport {
    let over_cap = src.len() > INSPECT_CAP;
    let data = src.read(0, src.len().min(INSPECT_CAP)).unwrap_or_default();
    let max_entries = if list_all { usize::MAX } else { MAX_ENTRIES };
    let (entries, total_entries, truncated, mut notes) = parse_tar_with(&data, max_entries);
    if over_cap {
        notes.push("tar exceeds inspection cap; listing truncated".into());
    }
    ArchiveReport {
        kind: "tar",
        gzip: None,
        entries,
        total_entries,
        truncated: truncated || over_cap,
        notes,
    }
}

fn read_cstr(src: &Source, off: &mut u64) -> Result<Option<String>, String> {
    let chunk = src.read(*off, 4096).map_err(|e| e.to_string())?;
    let end = chunk
        .iter()
        .position(|&b| b == 0)
        .ok_or("unterminated gzip header field")?;
    *off += end as u64 + 1;
    if end == 0 {
        Ok(None)
    } else {
        Ok(Some(String::from_utf8_lossy(&chunk[..end]).into_owned()))
    }
}

fn looks_tar(data: &[u8]) -> bool {
    data.len() >= 512 && &data[257..262] == b"ustar"
}

#[allow(dead_code)]
pub fn parse_tar(data: &[u8]) -> (Vec<TarEntry>, usize, bool, Vec<String>) {
    parse_tar_with(data, MAX_ENTRIES)
}

pub fn parse_tar_with(
    data: &[u8],
    max_entries: usize,
) -> (Vec<TarEntry>, usize, bool, Vec<String>) {
    let mut entries = Vec::new();
    let mut off = 0usize;
    let mut total = 0usize;
    let mut notes = Vec::new();
    let mut pending_name: Option<String> = None;
    let mut pending_link: Option<String> = None;
    let mut local_pax: Vec<(String, String)> = Vec::new();
    let mut global_pax: Vec<(String, String)> = Vec::new();
    while off + 512 <= data.len() {
        let h = &data[off..off + 512];
        if h.iter().all(|&b| b == 0) {
            return (entries, total, false, notes);
        }
        let stored_sum = octal(&h[148..156]);
        let calc_sum: u64 = h
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    b' ' as u64
                } else {
                    b as u64
                }
            })
            .sum();
        if stored_sum != calc_sum && notes.len() < 16 {
            notes.push(format!(
                "header checksum mismatch at offset {off}: stored {stored_sum:o}, calculated {calc_sum:o}"
            ));
        }
        let mut name = tar_name(h);
        let mut size = octal(&h[124..136]);
        let mode = octal(&h[100..108]) as u32;
        let mtime = octal(&h[136..148]);
        let typeflag = h[156];
        let mut link = if matches!(typeflag, b'1' | b'2') {
            cstr_field(&h[157..257])
        } else {
            String::new()
        };
        let header_size_usize = usize::try_from(size).unwrap_or(usize::MAX);
        let data_start = off + 512;
        let data_end = data_start.saturating_add(header_size_usize).min(data.len());
        if typeflag == b'L' || typeflag == b'K' {
            let long = String::from_utf8_lossy(&data[data_start..data_end])
                .trim_end_matches('\0')
                .to_string();
            if typeflag == b'L' {
                pending_name = Some(long);
            } else {
                pending_link = Some(long);
            }
        } else if typeflag == b'x' || typeflag == b'g' {
            let records = parse_pax(&data[data_start..data_end]);
            if typeflag == b'x' {
                local_pax = records;
            } else {
                global_pax = records;
            }
        } else if matches!(
            typeflag,
            0 | b'0' | b'1' | b'2' | b'3' | b'4' | b'5' | b'6' | b'7'
        ) {
            let pax = |key: &str| {
                local_pax
                    .iter()
                    .find(|(k, _)| k == key)
                    .or_else(|| global_pax.iter().find(|(k, _)| k == key))
                    .map(|(_, v)| v.clone())
            };
            if let Some(n) = pending_name.take() {
                name = n;
            } else if let Some(n) = pax("path") {
                name = n;
            }
            if matches!(typeflag, b'1' | b'2') {
                if let Some(l) = pending_link.take() {
                    link = l;
                } else if let Some(l) = pax("linkpath") {
                    link = l;
                }
            }
            if let Some(s) = pax("size").and_then(|s| s.parse::<u64>().ok()) {
                size = s;
            }
            let remaining = data.len().saturating_sub(data_start) as u64;
            if size > remaining && notes.len() < 16 {
                notes.push(format!(
                    "entry size {size} exceeds {remaining} remaining archive bytes"
                ));
            }
            if let Some(warning) = path_warning(&name)
                && notes.len() < 16
            {
                notes.push(format!("{warning} entry: {name}"));
            }
            total += 1;
            if entries.len() < max_entries {
                entries.push(TarEntry {
                    name,
                    link: (!link.is_empty()).then_some(link),
                    size,
                    mode,
                    mtime,
                    kind: match typeflag {
                        b'1' => 'h',
                        b'2' => 'l',
                        b'3' => 'c',
                        b'4' => 'b',
                        b'5' => 'd',
                        b'6' => 'p',
                        _ => 'f',
                    },
                });
            }
        }
        if !matches!(typeflag, b'L' | b'K' | b'x' | b'g') {
            local_pax.clear();
        }
        if !matches!(typeflag, b'K' | b'1' | b'2') {
            pending_link = None;
        }
        let size_usize = usize::try_from(size).unwrap_or(usize::MAX);
        if size == 0 {
            off = data_start;
        } else if size_usize == usize::MAX {
            return (entries, total, true, notes);
        } else {
            off = data_start.saturating_add(size_usize.div_ceil(512).saturating_mul(512));
        }
        if off > data.len() {
            return (entries, total, true, notes);
        }
    }
    if off < data.len() || data.len() % 512 != 0 {
        return (entries, total, true, notes);
    }
    (entries, total, false, notes)
}

fn parse_pax(data: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        let Some(space) = data[off..].iter().position(|&b| b == b' ') else {
            break;
        };
        let len = match std::str::from_utf8(&data[off..off + space])
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
        {
            Some(n) => n,
            None => break,
        };
        let Some(next) = off.checked_add(len) else {
            break;
        };
        if len <= space + 1 || next > data.len() {
            break;
        }
        let record = &data[off + space + 1..next];
        let record = record.strip_suffix(b"\n").unwrap_or(record);
        if let Some(eq) = record.iter().position(|&b| b == b'=') {
            let key = String::from_utf8_lossy(&record[..eq]).into_owned();
            let value = String::from_utf8_lossy(&record[eq + 1..]).into_owned();
            out.push((key, value));
        }
        off = next;
    }
    out
}

fn tar_name(h: &[u8]) -> String {
    let mut name = cstr_field(&h[..100]);
    if h.len() >= 262 && &h[257..262] == b"ustar" {
        let prefix = cstr_field(&h[345..500]);
        if !prefix.is_empty() {
            name = format!("{prefix}/{name}");
        }
    }
    name
}

fn cstr_field(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_string()
}

fn octal(b: &[u8]) -> u64 {
    let mut v = 0u64;
    let mut started = false;
    for &c in b {
        if (b'0'..=b'7').contains(&c) {
            v = v * 8 + (c - b'0') as u64;
            started = true;
        } else if !started && (c == b' ' || c == 0) {
            continue;
        } else {
            break;
        }
    }
    v
}

pub fn gzip_os(v: u8) -> &'static str {
    match v {
        0 => "fat",
        1 => "amiga",
        2 => "vms",
        3 => "unix",
        6 => "hpfs",
        7 => "macintosh",
        10 => "ntfs",
        11 => "qnx",
        13 => "acorn",
        255 => "unknown",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar_header(name: &str, size: u64, typeflag: u8) -> [u8; 512] {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(b"0000644\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        h[136..148].copy_from_slice(b"17000000000\0");
        h[148..156].copy_from_slice(b"        ");
        h[156] = typeflag;
        h[257..265].copy_from_slice(b"ustar\x0000");
        let sum: u32 = h.iter().map(|&b| b as u32).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        h
    }

    #[test]
    fn tar_listing() {
        let mut data = Vec::new();
        data.extend_from_slice(&tar_header("hello.txt", 6, b'0'));
        data.extend_from_slice(b"hello\n");
        data.resize(1024, 0);
        data.extend_from_slice(&tar_header("dir/", 0, b'5'));
        data.resize(2560, 0);
        let r = inspect_tar(&Source::from_mem(data));
        assert_eq!(r.total_entries, 2);
        assert_eq!(r.entries[0].name, "hello.txt");
        assert_eq!(r.entries[0].kind, 'f');
        assert_eq!(r.entries[0].size, 6);
        assert_eq!(r.entries[1].name, "dir/");
        assert_eq!(r.entries[1].kind, 'd');
        assert!(!r.truncated);
    }

    #[test]
    fn tar_full_listing_exceeds_default_cap() {
        let mut data = Vec::new();
        for i in 0..510 {
            data.extend_from_slice(&tar_header(&format!("f{i}.txt"), 0, b'0'));
        }
        data.extend_from_slice(&[0u8; 1024]);

        let default = inspect_tar(&Source::from_mem(data.clone()));
        assert_eq!(default.total_entries, 510);
        assert_eq!(default.entries.len(), MAX_ENTRIES);

        let all = inspect_tar_with(&Source::from_mem(data), true);
        assert_eq!(all.total_entries, 510);
        assert_eq!(all.entries.len(), 510);
    }

    #[test]
    fn tar_truncated_flagged() {
        let mut data = tar_header("a.bin", 4096, b'0').to_vec();
        data.resize(600, 0);
        let r = inspect_tar(&Source::from_mem(data));
        assert!(r.truncated);
    }

    #[test]
    fn gzip_payload_crc_and_isize() {
        let payload = [203, 72, 205, 201, 201, 87, 40, 207, 47, 202, 73, 1, 0];
        let mut gz = vec![31, 139, 8, 0, 0, 0, 0, 0, 0, 255];
        gz.extend_from_slice(&payload);
        gz.extend_from_slice(&hash::crc32(b"hello world").to_le_bytes());
        gz.extend_from_slice(&11u32.to_le_bytes());
        let r = inspect_gzip(&Source::from_mem(gz)).unwrap();
        assert_eq!(r.kind, "gzip");
        let g = r.gzip.unwrap();
        assert_eq!(g.comp_len, payload.len() as u64);
        assert_eq!(g.crc_ok, Some(true));
        assert_eq!(g.isize, Some(11));
        assert_eq!(g.isize_ok, Some(true));
        assert!(r.entries.is_empty());
    }

    #[test]
    fn gzip_header_fields() {
        let mut gz = vec![31, 139, 8, 8 | 16, 0, 241, 83, 101, 2, 3];
        gz.extend_from_slice(b"orig.bin\0");
        gz.extend_from_slice(b"made by tests\0");
        gz.extend_from_slice(&[203, 72, 205, 201, 201, 87, 40, 207, 47, 202, 73, 1, 0]);
        gz.extend_from_slice(&hash::crc32(b"hello world").to_le_bytes());
        gz.extend_from_slice(&11u32.to_le_bytes());
        let r = inspect_gzip(&Source::from_mem(gz)).unwrap();
        let g = r.gzip.unwrap();
        assert_eq!(g.name.as_deref(), Some("orig.bin"));
        assert_eq!(g.comment.as_deref(), Some("made by tests"));
        assert_eq!(g.mtime, 1700000000);
        assert_eq!(crate::archive::gzip_os(g.os), "unix");
    }

    #[test]
    fn gzip_wrapping_tar() {
        const GZDATA: &[u8] = &[
            31, 139, 8, 0, 0, 241, 83, 101, 2, 255, 237, 211, 193, 10, 131, 48, 12, 198, 241, 156,
            247, 20, 125, 130, 45, 150, 180, 125, 30, 193, 129, 3, 97, 160, 21, 246, 248, 139, 222,
            244, 48, 79, 238, 226, 255, 119, 73, 40, 133, 64, 194, 215, 63, 135, 225, 125, 175,
            159, 42, 231, 81, 151, 205, 214, 234, 246, 85, 181, 137, 210, 88, 138, 86, 138, 218,
            250, 94, 150, 239, 65, 229, 15, 230, 169, 182, 163, 143, 148, 107, 234, 151, 251, 7,
            95, 193, 77, 112, 65, 221, 107, 124, 156, 61, 227, 48, 255, 222, 111, 243, 159, 83,
            142, 18, 18, 249, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 126, 250, 2, 147, 121, 27,
            177, 0, 40, 0, 0,
        ];
        let r = inspect_gzip(&Source::from_mem(GZDATA.to_vec())).unwrap();
        assert_eq!(r.kind, "gzip + tar");
        assert!(r.total_entries >= 2);
        let names: Vec<&str> = r.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"hello.txt"));
        assert!(names.contains(&"dir/"));
        let g = r.gzip.as_ref().unwrap();
        assert_eq!(g.crc_ok, Some(true));
        assert_eq!(g.isize_ok, Some(true));
    }

    #[test]
    fn gzip_multi_member() {
        let payload = [203, 72, 205, 201, 201, 87, 40, 207, 47, 202, 73, 1, 0];
        let mut member = vec![31, 139, 8, 0, 0, 0, 0, 0, 0, 255];
        member.extend_from_slice(&payload);
        member.extend_from_slice(&hash::crc32(b"hello world").to_le_bytes());
        member.extend_from_slice(&11u32.to_le_bytes());
        let mut gz = member.clone();
        gz.extend_from_slice(&member);
        let r = inspect_gzip(&Source::from_mem(gz)).unwrap();
        let g = r.gzip.unwrap();
        assert_eq!(g.members, 2);
        assert_eq!(g.total_uncompressed, 22);
        assert_eq!(g.comp_len, 26);
        assert_eq!(g.crc_ok, Some(true));
        assert_eq!(g.isize_ok, Some(true));
        assert_eq!(g.isize, Some(11));
    }

    #[test]
    fn tar_pax_size_beyond_buffer_is_flagged() {
        let value = "18446744073709551615";
        let body = format!("size={value}\n");
        let pax = format!("{} {body}", body.len() + 3);
        let mut data = Vec::new();
        data.extend_from_slice(&tar_header("PaxHeaders/x", pax.len() as u64, b'x'));
        data.extend_from_slice(pax.as_bytes());
        data.resize(1024, 0);
        data.extend_from_slice(&tar_header("a.txt", 0, b'0'));
        data.resize(2048, 0);
        let r = inspect_tar(&Source::from_mem(data));
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].size, u64::MAX);
        assert!(
            r.notes
                .iter()
                .any(|n| n.contains("exceeds") && n.contains("archive bytes"))
        );
        assert!(r.truncated);
    }

    #[test]
    fn gzip_unterminated_header_field_is_error() {
        let mut gz = vec![31, 139, 8, 8, 0, 0, 0, 0, 0, 3];
        gz.extend_from_slice(b"no-nul-here");
        let err = gzip_header(&Source::from_mem(gz), 0).unwrap_err();
        assert!(err.contains("unterminated"));
    }

    #[test]
    fn gzip_junk_never_panics() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut data = vec![31u8, 139, 8, 0];
        while data.len() < 3000 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            data.push((state >> 33) as u8);
        }
        for n in 0..600 {
            let _ = inspect_gzip(&Source::from_mem(data[..n].to_vec()));
        }
    }
}
