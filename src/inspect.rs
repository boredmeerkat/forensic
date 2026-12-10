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
use crate::magic::Format;
use crate::source::Source;
use crate::util::{find_sub, format_size, u16be, u16le, u32be, u32le};

pub fn for_format(format: Format, src: &Source) -> Option<(&'static str, Vec<(String, String)>)> {
    let (title, fields) = match format {
        Format::Png => ("png image", png(src)),
        Format::Jpeg => ("jpeg image", jpeg(src)),
        Format::Gif => ("gif image", gif(src)),
        Format::Tiff => ("tiff image", tiff(src)),
        Format::Pdf => ("pdf document", pdf(src)),
        Format::Wasm => ("webassembly", wasm(src)),
        Format::Sqlite => ("sqlite database", sqlite(src)),
        Format::Xz => ("xz stream", xz(src)),
        Format::Zstd => ("zstd frame", zstd(src)),
        Format::Bzip2 => ("bzip2 stream", bzip2(src)),
        _ => return None,
    };
    if fields.is_empty() {
        None
    } else {
        Some((title, fields))
    }
}

fn png(src: &Source) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(data) = src.read(0, 1 << 20) else {
        return out;
    };
    if data.len() < 33 || &data[..4] != b"\x89PNG" || &data[12..16] != b"IHDR" {
        return out;
    }
    let w = u32be(&data, 16);
    let h = u32be(&data, 20);
    out.push(("size".into(), format!("{w}x{h}")));
    out.push(("bit depth".into(), data[24].to_string()));
    out.push(("color type".into(), png_color(data[25]).into()));
    out.push((
        "interlace".into(),
        if data[28] != 0 { "adam7" } else { "none" }.into(),
    ));

    let mut o = 8usize;
    let mut chunks = 0usize;
    let mut text: Vec<String> = Vec::new();
    let mut exif = false;
    while o + 12 <= data.len() && chunks < 512 {
        let len = u32be(&data, o) as usize;
        let ctype = &data[o + 4..o + 8];
        let Some(body_end) = o.checked_add(8).and_then(|start| start.checked_add(len)) else {
            break;
        };
        let body = &data[o + 8..body_end.min(data.len())];
        if ctype == b"tEXt" || ctype == b"iTXt" {
            let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
            let kw = String::from_utf8_lossy(&body[..end.min(32)]).to_string();
            if !kw.is_empty() && !text.contains(&kw) && text.len() < 8 {
                text.push(kw);
            }
        } else if ctype == b"eXIf" {
            exif = true;
        }
        let Some(next) = o.checked_add(12).and_then(|start| start.checked_add(len)) else {
            break;
        };
        if next <= o || next > data.len() {
            break;
        }
        o = next;
        chunks += 1;
    }
    if !text.is_empty() {
        out.push(("text".into(), text.join(", ")));
    }
    if exif {
        out.push(("exif".into(), "present".into()));
    }
    out
}

fn png_color(c: u8) -> &'static str {
    match c {
        0 => "grayscale",
        2 => "rgb",
        3 => "palette",
        4 => "grayscale+alpha",
        6 => "rgba",
        _ => "unknown",
    }
}

fn jpeg(src: &Source) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(data) = src.read(0, 1 << 20) else {
        return out;
    };
    if data.len() < 4 || data[0] != 0xff || data[1] != 0xd8 {
        return out;
    }
    let mut o = 2usize;
    let mut sof: Option<(u32, u32, u8, u16)> = None;
    let mut jfif = None;
    let mut exif = None;
    let mut markers = 0usize;
    while o + 4 <= data.len() && markers < 256 {
        if data[o] != 0xff {
            break;
        }
        let marker = data[o + 1];
        if marker == 0xff {
            o += 1;
            continue;
        }
        if marker == 0xd8 || marker == 0x01 || (0xd0..=0xd7).contains(&marker) {
            o += 2;
            continue;
        }
        let len = u16be(&data, o + 2) as usize;
        if len < 2 || o + 2 + len > data.len() {
            break;
        }
        let seg = &data[o + 4..o + 2 + len];
        match marker {
            0xe0 if seg.len() >= 7 && seg.starts_with(b"JFIF\0") => {
                jfif = Some(format!("{}.{:02}", seg[5], seg[6]));
            }
            0xe1 if seg.len() > 6 && seg.starts_with(b"Exif\0\0") => {
                exif = Some(&seg[6..]);
            }
            0xc0..=0xc3 => {
                if seg.len() >= 6 {
                    sof = Some((
                        u16be(seg, 3) as u32,
                        u16be(seg, 1) as u32,
                        seg[5],
                        marker as u16,
                    ));
                }
            }
            _ => {}
        }
        if marker == 0xda {
            break;
        }
        o += 2 + len;
        markers += 1;
    }
    let mut exif_fields = Vec::new();
    if let Some(e) = exif {
        exif_fields = tiff_fields(e);
    }
    if let Some((w, h, comps, m)) = sof {
        out.push(("size".into(), format!("{w}x{h}")));
        out.push((
            "mode".into(),
            match m {
                0xc0 => "baseline",
                0xc1 => "extended sequential",
                0xc2 => "progressive",
                _ => "lossless",
            }
            .into(),
        ));
        out.push(("components".into(), comps.to_string()));
    } else if let Some((_, v)) = exif_fields.iter().find(|(k, _)| k == "size") {
        out.push(("size".into(), v.clone()));
    }
    if let Some(v) = jfif {
        out.push(("jfif".into(), v));
    }
    if exif.is_some() {
        out.push(("exif".into(), "present".into()));
        for (k, v) in exif_fields {
            if k != "size" {
                out.push((format!("exif {k}"), v));
            }
        }
    }
    out
}

fn gif(src: &Source) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(data) = src.read(0, 16) else {
        return out;
    };
    if data.len() < 10 || &data[..3] != b"GIF" {
        return out;
    }
    let version = String::from_utf8_lossy(&data[3..6]).to_string();
    out.push(("version".into(), version));
    out.push((
        "size".into(),
        format!("{}x{}", u16le(&data, 6), u16le(&data, 8)),
    ));
    out
}

fn tiff(src: &Source) -> Vec<(String, String)> {
    let Ok(data) = src.read(0, 1 << 20) else {
        return Vec::new();
    };
    tiff_fields(&data)
}

fn tiff_fields(data: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if data.len() < 8 {
        return out;
    }
    let be = match &data[..4] {
        b"II*\0" => false,
        b"MM\0*" => true,
        _ => return out,
    };
    let r16 = |b: &[u8], o: usize| if be { u16be(b, o) } else { u16le(b, o) };
    let r32 = |b: &[u8], o: usize| if be { u32be(b, o) } else { u32le(b, o) };
    let ifd = r32(data, 4) as usize;
    let Some(ifd_end) = ifd.checked_add(2) else {
        return out;
    };
    if ifd_end > data.len() {
        return out;
    }
    let count = r16(data, ifd) as usize;
    for i in 0..count.min(256) {
        let Some(e) = ifd_end.checked_add(i * 12) else {
            break;
        };
        let Some(e_end) = e.checked_add(12) else {
            break;
        };
        if e_end > data.len() {
            break;
        }
        let tag = r16(data, e);
        let ftype = r16(data, e + 2);
        let n = r32(data, e + 4) as usize;
        let key = match tag {
            0x0100 => "width",
            0x0101 => "height",
            0x010f => "make",
            0x0110 => "model",
            0x0131 => "software",
            0x0132 => "datetime",
            _ => continue,
        };
        if tag == 0x0100 || tag == 0x0101 {
            let v = if ftype == 3 {
                r16(data, e + 8) as u64
            } else {
                r32(data, e + 8) as u64
            };
            out.push((key.into(), v.to_string()));
            continue;
        }
        if ftype != 2 {
            continue;
        }
        let (start, len) = if n <= 4 {
            (e + 8, n)
        } else {
            (r32(data, e + 8) as usize, n.min(64))
        };
        let Some(end) = start.checked_add(len) else {
            continue;
        };
        if end > data.len() {
            continue;
        }
        let s = String::from_utf8_lossy(&data[start..end])
            .trim_end_matches('\0')
            .trim()
            .to_string();
        if !s.is_empty() {
            out.push((key.into(), s));
        }
    }
    out
}

fn pdf(src: &Source) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(data) = src.read(0, 1 << 20) else {
        return out;
    };
    if !data.starts_with(b"%PDF-") {
        return out;
    }
    let version: String = data[5..]
        .iter()
        .take_while(|&&b| b.is_ascii_digit() || b == b'.')
        .map(|&b| b as char)
        .collect();
    if !version.is_empty() {
        out.push(("version".into(), version));
    }
    for key in [
        "/Title",
        "/Author",
        "/Producer",
        "/Creator",
        "/CreationDate",
    ] {
        if let Some(i) = find_sub(&data, key.as_bytes()) {
            let rest = &data[i + key.len()..];
            let mut j = 0usize;
            while j < rest.len()
                && (rest[j] == b' ' || rest[j] == b'\t' || rest[j] == b'\r' || rest[j] == b'\n')
            {
                j += 1;
            }
            if j < rest.len() && rest[j] == b'(' {
                let s = &rest[j + 1..];
                let end = s
                    .iter()
                    .position(|&b| b == b')')
                    .unwrap_or(s.len())
                    .min(256);
                let raw = &s[..end];
                if raw.iter().all(|&b| b != 0) {
                    let val = String::from_utf8_lossy(raw).trim().to_string();
                    if !val.is_empty() {
                        out.push((key[1..].to_ascii_lowercase(), val));
                    }
                }
            }
        }
    }
    out
}

fn wasm(src: &Source) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(hdr) = src.read(0, 8) else {
        return out;
    };
    if hdr.len() < 8 || &hdr[..4] != b"\0asm" {
        return out;
    }
    let len = src.len();
    let mut o = 8u64;
    let mut count = 0usize;
    let mut names: Vec<String> = Vec::new();
    while o < len && count < 256 {
        let Ok(b) = src.read(o, 1) else {
            break;
        };
        let id = b[0];
        let Some((size, n)) = read_uleb(src, o + 1) else {
            break;
        };
        let body = o + 1 + n;
        if body > len {
            break;
        }
        if names.len() < 12 {
            names.push(format!("{}({size})", wasm_section(id)));
        }
        if (id == 2 || id == 7)
            && let Some((c, _)) = read_uleb(src, body)
        {
            out.push((
                if id == 2 { "imports" } else { "exports" }.into(),
                c.to_string(),
            ));
        }
        let next = body.saturating_add(size);
        if next <= o {
            break;
        }
        o = next;
        count += 1;
    }
    out.insert(0, ("section count".into(), count.to_string()));
    if count > 0 {
        out.insert(1, ("sections".into(), names.join(" ")));
    }
    out
}

fn wasm_section(id: u8) -> &'static str {
    match id {
        0 => "custom",
        1 => "type",
        2 => "import",
        3 => "function",
        4 => "table",
        5 => "memory",
        6 => "global",
        7 => "export",
        8 => "start",
        9 => "element",
        10 => "code",
        11 => "data",
        12 => "datacount",
        13 => "tag",
        _ => "unknown",
    }
}

fn sqlite(src: &Source) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(hdr) = src.read(0, 100) else {
        return out;
    };
    if hdr.len() < 100 || !hdr.starts_with(b"SQLite format 3\0") {
        return out;
    }
    let page_size = match u16be(&hdr, 16) {
        1 => 65536u32,
        v => v as u32,
    };
    out.push(("page size".into(), format_size(page_size as u64)));
    let encoding = match u32be(&hdr, 56) {
        1 => "utf-8",
        2 => "utf-16le",
        3 => "utf-16be",
        _ => "unknown",
    };
    out.push(("encoding".into(), encoding.into()));
    out.push(("pages".into(), format_size(u32be(&hdr, 28) as u64)));
    let freelist = u32be(&hdr, 36);
    if freelist > 0 {
        out.push(("freelist pages".into(), freelist.to_string()));
    }
    let user_version = u32be(&hdr, 60);
    if user_version > 0 {
        out.push(("user version".into(), user_version.to_string()));
    }
    let app_id = u32be(&hdr, 68);
    if app_id > 0 {
        out.push(("application id".into(), format!("0x{app_id:08x}")));
    }
    if let Ok(data) = src.read(0, src.len().min(1 << 20)) {
        let names = sqlite_objects(&data);
        if !names.is_empty() {
            out.push(("schema objects (heuristic)".into(), names.join(", ")));
        }
    }
    out
}

fn sqlite_objects(data: &[u8]) -> Vec<String> {
    const KEYS: &[&[u8]] = &[
        b"CREATE TABLE ",
        b"CREATE INDEX ",
        b"CREATE UNIQUE INDEX ",
        b"CREATE VIEW ",
        b"CREATE TRIGGER ",
    ];
    let mut out: Vec<String> = Vec::new();
    for kw in KEYS {
        let mut pos = 0usize;
        while let Some(i) = find_sub(&data[pos..], kw) {
            let mut p = pos + i + kw.len();
            if data[p..].starts_with(b"IF NOT EXISTS ") {
                p += 14;
            }
            while p < data.len() && (data[p] == b' ' || data[p] == b'\t') {
                p += 1;
            }
            let name = if p < data.len() {
                match data[p] {
                    q @ (b'"' | b'\'' | b'`' | b'[') => {
                        let close = match q {
                            b'[' => b']',
                            c => c,
                        };
                        let rest = &data[p + 1..];
                        let end = rest.iter().position(|&b| b == close).unwrap_or(rest.len());
                        String::from_utf8_lossy(&rest[..end.min(64)]).to_string()
                    }
                    _ => {
                        let rest = &data[p..];
                        let end = rest
                            .iter()
                            .take(64)
                            .position(|&b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'$'))
                            .unwrap_or(rest.len().min(64));
                        String::from_utf8_lossy(&rest[..end]).to_string()
                    }
                }
            } else {
                String::new()
            };
            if !name.is_empty() && !out.contains(&name) {
                out.push(name);
            }
            if out.len() >= 16 {
                return out;
            }
            pos = p.max(pos + i + 1);
        }
    }
    out
}

fn xz(src: &Source) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(head) = src.read(0, 16) else {
        return out;
    };
    if head.len() < 12 || &head[..6] != b"\xfd7zXZ\0" {
        return out;
    }
    let check = match head[7] & 0x0f {
        0 => "none",
        1 => "crc32",
        4 => "crc64",
        10 => "sha256",
        _ => "unknown",
    };
    out.push(("check".into(), check.into()));

    if let Ok(bh) = src.read(12, 256)
        && bh.len() >= 2
    {
        let bflags = bh[1];
        let mut p = 2usize;
        let skip = |p: &mut usize| {
            if let Some((_, n)) = uleb(&bh[*p..]) {
                *p += n;
            }
        };
        if bflags & 0x40 != 0 {
            skip(&mut p);
        }
        if bflags & 0x80 != 0 {
            skip(&mut p);
        }
        if p < bh.len()
            && let Some((fid, n)) = uleb(&bh[p..])
        {
            p += n;
            if let Some((psize, n2)) = uleb(&bh[p..]) {
                p += n2;
                if fid == 0x21 && psize == 1 && p < bh.len() {
                    let d = bh[p] as u64;
                    let dict = if d == 40 {
                        u32::MAX as u64
                    } else {
                        (2 | (d & 1)) << (d / 2 + 11)
                    };
                    out.push(("dict size".into(), format!("{} bytes", format_size(dict))));
                }
            }
        }
    }

    let len = src.len();
    if len >= 12
        && let Ok(foot) = src.read(len - 12, 12)
        && foot.len() == 12
    {
        let magic_ok = &foot[10..12] == b"YZ";
        let flags_match = foot[8] == head[6] && foot[9] == head[7];
        let crc_ok = hash::crc32(&foot[4..10]) == u32le(&foot, 0);
        let status = if magic_ok && flags_match && crc_ok {
            "valid"
        } else {
            "invalid"
        };
        out.push(("footer".into(), status.into()));
    }
    out
}

fn zstd(src: &Source) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(h) = src.read(0, 18) else {
        return out;
    };
    if h.len() < 5 || &h[..4] != b"\x28\xb5\x2f\xfd" {
        return out;
    }
    let fhd = h[4];
    let fcs_flag = fhd >> 6;
    let single = fhd & 0x20 != 0;
    let checksum = fhd & 0x04 != 0;
    let did = fhd & 3;
    let mut p = 5usize;
    out.push((
        "single segment".into(),
        if single { "yes" } else { "no" }.into(),
    ));
    if !single && p < h.len() {
        let wd = h[p];
        p += 1;
        let log = 10 + (wd >> 3) as u64;
        if log < 64 {
            let base = 1u64 << log;
            let add = (base / 8) * (wd & 7) as u64;
            out.push((
                "window".into(),
                format!("{} bytes", format_size(base + add)),
            ));
        }
    }
    let dict_id = match did {
        0 => None,
        1 if p < h.len() => {
            let v = h[p] as u64;
            p += 1;
            Some(v)
        }
        2 if p + 2 <= h.len() => {
            let v = u16le(&h, p) as u64;
            p += 2;
            Some(v)
        }
        3 if p + 4 <= h.len() => {
            let v = u32le(&h, p) as u64;
            p += 4;
            Some(v)
        }
        _ => None,
    };
    if let Some(v) = dict_id
        && v != 0
    {
        out.push(("dictionary id".into(), format!("0x{v:x}")));
    }
    let fcs_len = match fcs_flag {
        0 if single => 1,
        0 => 0,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if fcs_len > 0 && p + fcs_len <= h.len() {
        let v = match fcs_len {
            1 => h[p] as u64 + 256,
            2 => u16le(&h, p) as u64 + 256,
            4 => u32le(&h, p) as u64,
            _ => {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&h[p..p + 8]);
                u64::from_le_bytes(arr)
            }
        };
        out.push(("content size".into(), format_size(v)));
    }
    if checksum {
        out.push(("content checksum".into(), "present".into()));
    }
    out
}

fn bzip2(src: &Source) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(h) = src.read(0, 10) else {
        return out;
    };
    if h.len() < 4 || &h[..3] != b"BZh" {
        return out;
    }
    let level = h[3];
    if (b'1'..=b'9').contains(&level) {
        out.push(("block size".into(), format!("{}00k", (level - b'0') as u32)));
    }
    if h.len() >= 10 {
        let magic_ok = h[4..10] == [0x31, 0x41, 0x59, 0x26, 0x53, 0x59];
        out.push((
            "stream header".into(),
            if magic_ok {
                "valid"
            } else {
                "unexpected bytes"
            }
            .into(),
        ));
    }
    out
}

pub fn java_class(src: &Source) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(data) = src.read(0, 16 << 20) else {
        return out;
    };
    if data.len() < 10 || &data[..4] != b"\xca\xfe\xba\xbe" {
        return out;
    }
    let major = u16be(&data, 6);
    let minor = u16be(&data, 4);
    out.push(("major".into(), major.to_string()));
    if minor > 0 {
        out.push(("minor".into(), minor.to_string()));
    }
    let cp_count = u16be(&data, 8) as usize;
    if cp_count == 0 {
        return out;
    }
    let mut utf8: Vec<Option<(usize, usize)>> = vec![None; cp_count];
    let mut classes: Vec<Option<u16>> = vec![None; cp_count];
    let mut o = 10usize;
    let mut i = 1usize;
    while i < cp_count && o < data.len() {
        let tag = data[o];
        o += 1;
        match tag {
            1 => {
                if o + 2 > data.len() {
                    return out;
                }
                let len = u16be(&data, o) as usize;
                o += 2;
                if o + len > data.len() {
                    return out;
                }
                utf8[i] = Some((o, len));
                o += len;
            }
            3 | 4 | 9 | 10 | 11 | 12 | 17 | 18 => o += 4,
            5 | 6 => {
                o += 8;
                i += 1;
            }
            7 => {
                if o + 2 > data.len() {
                    return out;
                }
                classes[i] = Some(u16be(&data, o));
                o += 2;
            }
            8 | 16 | 19 | 20 => o += 2,
            15 => o += 3,
            _ => return out,
        }
        if o > data.len() {
            return out;
        }
        i += 1;
    }
    if o + 4 > data.len() {
        return out;
    }
    let this_class = u16be(&data, o + 2) as usize;
    let name = classes
        .get(this_class)
        .copied()
        .flatten()
        .and_then(|ni| utf8.get(ni as usize).copied().flatten())
        .map(|(off, len)| {
            data.get(off..off + len)
                .map(|b| String::from_utf8_lossy(b).replace('/', "."))
                .unwrap_or_default()
        })
        .filter(|s| !s.is_empty() && s.len() < 512);
    if let Some(n) = name {
        out.insert(0, ("class".into(), n));
    }
    out.push(("constant pool".into(), (cp_count - 1).to_string()));
    out
}

fn read_uleb(src: &Source, off: u64) -> Option<(u64, u64)> {
    let b = src.read(off, 10).ok()?;
    let (v, n) = uleb(&b)?;
    Some((v, n as u64))
}

fn uleb(b: &[u8]) -> Option<(u64, usize)> {
    let mut x = 0u64;
    let mut s = 0u32;
    for (i, &byte) in b.iter().enumerate().take(10) {
        if byte < 0x80 {
            return Some(((x | (byte as u64) << s), i + 1));
        }
        x |= ((byte & 0x7f) as u64) << s;
        s += 7;
        if s >= 64 {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_header_and_text() {
        let mut d = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&640u32.to_be_bytes());
        ihdr.extend_from_slice(&480u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        d.extend_from_slice(&13u32.to_be_bytes());
        d.extend_from_slice(b"IHDR");
        d.extend_from_slice(&ihdr);
        d.extend_from_slice(&[0, 0, 0, 0]);
        let text = b"Comment\0hi";
        d.extend_from_slice(&(text.len() as u32).to_be_bytes());
        d.extend_from_slice(b"tEXt");
        d.extend_from_slice(text);
        d.extend_from_slice(&[0, 0, 0, 0]);
        let f = png(&Source::from_mem(d));
        assert!(f.iter().any(|(k, v)| k == "size" && v == "640x480"));
        assert!(f.iter().any(|(k, v)| k == "color type" && v == "rgba"));
        assert!(f.iter().any(|(k, v)| k == "text" && v == "Comment"));
    }

    #[test]
    fn jpeg_sof_and_jfif() {
        let mut d = vec![0xff, 0xd8, 0xff, 0xe0];
        let jfif = b"JFIF\0\x01\x02\x00\x00\x01\x00\x01\x00\x00";
        d.extend_from_slice(&((jfif.len() + 2) as u16).to_be_bytes());
        d.extend_from_slice(jfif);
        d.extend_from_slice(&[0xff, 0xc0]);
        let sof = [8u8, 0, 100, 0, 200, 3];
        d.extend_from_slice(&((sof.len() + 2) as u16).to_be_bytes());
        d.extend_from_slice(&sof);
        d.extend_from_slice(&[0xff, 0xd9]);
        let f = jpeg(&Source::from_mem(d));
        assert!(f.iter().any(|(k, v)| k == "size" && v == "200x100"));
        assert!(f.iter().any(|(k, v)| k == "jfif" && v == "1.02"));
        assert!(f.iter().any(|(k, v)| k == "mode" && v == "baseline"));
    }

    #[test]
    fn tiff_little_endian_tags() {
        let mut d = b"II*\0".to_vec();
        d.extend_from_slice(&8u32.to_le_bytes());
        d.extend_from_slice(&2u16.to_le_bytes());
        let entry = |tag: u16, ftype: u16, count: u32, val: [u8; 4], out: &mut Vec<u8>| {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&ftype.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&val);
        };
        entry(0x0100, 4, 1, 320u32.to_le_bytes(), &mut d);
        let make = b"ACME\0";
        let make_off = 8 + 2 + 24 + 4;
        entry(
            0x010f,
            2,
            make.len() as u32,
            (make_off as u32).to_le_bytes(),
            &mut d,
        );
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(make);
        let f = tiff(&Source::from_mem(d));
        assert!(f.iter().any(|(k, v)| k == "width" && v == "320"));
        assert!(f.iter().any(|(k, v)| k == "make" && v == "ACME"));
    }

    #[test]
    fn png_huge_chunk_length_is_bounded() {
        let mut d = b"\x89PNG\r\n\x1a\n".to_vec();
        d.extend_from_slice(&13u32.to_be_bytes());
        d.extend_from_slice(b"IHDR");
        d.extend_from_slice(&1u32.to_be_bytes());
        d.extend_from_slice(&1u32.to_be_bytes());
        d.extend_from_slice(&[8, 6, 0, 0, 0]);
        d.extend_from_slice(&[0, 0, 0, 0]);
        d.extend_from_slice(&u32::MAX.to_be_bytes());
        d.extend_from_slice(b"tEXt");
        d.extend_from_slice(&[0u8; 12]);
        let _ = png(&Source::from_mem(d));
    }

    #[test]
    fn tiff_huge_ifd_offset_is_bounded() {
        let mut d = b"II*\0".to_vec();
        d.extend_from_slice(&u32::MAX.to_le_bytes());
        d.extend_from_slice(&[0u8; 32]);
        assert!(tiff(&Source::from_mem(d)).is_empty());
    }

    #[test]
    fn pdf_info_strings() {
        let d =
            b"%PDF-1.7\n1 0 obj\n/Producer (genpdf 1.2)\n/Creator (unit test)\nendobj\n".to_vec();
        let f = pdf(&Source::from_mem(d));
        assert!(f.iter().any(|(k, v)| k == "version" && v == "1.7"));
        assert!(f.iter().any(|(k, v)| k == "producer" && v == "genpdf 1.2"));
        assert!(f.iter().any(|(k, v)| k == "creator" && v == "unit test"));
    }

    #[test]
    fn wasm_sections() {
        let mut d = b"\0asm\x01\0\0\0".to_vec();
        d.extend_from_slice(&[1, 3, 0x60, 0, 0]);
        d.extend_from_slice(&[2, 2, 1, 0]);
        d.extend_from_slice(&[7, 2, 1, 0]);
        let f = wasm(&Source::from_mem(d));
        assert!(f.iter().any(|(k, v)| k == "section count" && v == "3"));
        assert!(f.iter().any(|(k, v)| k == "imports" && v == "1"));
        assert!(f.iter().any(|(k, v)| k == "exports" && v == "1"));
    }

    #[test]
    fn sqlite_header_and_schema() {
        let mut d = vec![0u8; 4096];
        d[..16].copy_from_slice(b"SQLite format 3\0");
        d[16..18].copy_from_slice(&4096u16.to_be_bytes());
        d[28..32].copy_from_slice(&7u32.to_be_bytes());
        d[56..60].copy_from_slice(&1u32.to_be_bytes());
        d[68..72].copy_from_slice(&0x424a_5342u32.to_be_bytes());
        let sql = b"CREATE TABLE users(id INTEGER);";
        d[100..100 + sql.len()].copy_from_slice(sql);
        let f = sqlite(&Source::from_mem(d));
        assert!(f.iter().any(|(k, v)| k == "page size" && v == "4,096"));
        assert!(f.iter().any(|(k, v)| k == "encoding" && v == "utf-8"));
        assert!(
            f.iter()
                .any(|(k, v)| k.starts_with("schema") && v == "users")
        );
    }

    #[test]
    fn xz_header_and_footer() {
        let mut d = b"\xfd7zXZ\0".to_vec();
        d.extend_from_slice(&[0x00, 0x04]);
        let header_crc_slice = [0x00u8, 0x04];
        d.extend_from_slice(&hash::crc32(&header_crc_slice).to_le_bytes());
        d.extend_from_slice(&[0x00, 0x00]);
        d.push(0);
        let foot_flags = [0x00u8, 0x04];
        let mut foot = hash::crc32(&{
            let mut v = 4u32.to_le_bytes().to_vec();
            v.extend_from_slice(&foot_flags);
            v
        })
        .to_le_bytes()
        .to_vec();
        foot.extend_from_slice(&4u32.to_le_bytes());
        foot.extend_from_slice(&foot_flags);
        foot.extend_from_slice(b"YZ");
        d.extend_from_slice(&foot);
        let f = xz(&Source::from_mem(d));
        assert!(f.iter().any(|(k, v)| k == "check" && v == "crc64"));
        assert!(f.iter().any(|(k, v)| k == "footer" && v == "valid"));
    }

    #[test]
    fn zstd_frame_header() {
        let mut d = b"\x28\xb5\x2f\xfd".to_vec();
        d.push(0b0000_0100);
        d.push(11);
        d.extend_from_slice(&[0u8, 0, 0, 0]);
        let f = zstd(&Source::from_mem(d));
        assert!(
            f.iter()
                .any(|(k, v)| k == "content checksum" && v == "present")
        );
        assert!(f.iter().any(|(k, _)| k == "window"));
    }

    #[test]
    fn bzip2_header() {
        let mut d = b"BZh9".to_vec();
        d.extend_from_slice(&[0x31, 0x41, 0x59, 0x26, 0x53, 0x59]);
        let f = bzip2(&Source::from_mem(d));
        assert!(f.iter().any(|(k, v)| k == "block size" && v == "900k"));
        assert!(f.iter().any(|(k, v)| k == "stream header" && v == "valid"));
    }

    #[test]
    fn java_class_name() {
        let mut cp = vec![0u8, 3];
        cp.extend_from_slice(&[1]);
        cp.extend_from_slice(&(9u16).to_be_bytes());
        cp.extend_from_slice(b"com/x/Yab");
        cp.extend_from_slice(&[7]);
        cp.extend_from_slice(&1u16.to_be_bytes());
        let mut d = b"\xca\xfe\xba\xbe".to_vec();
        d.extend_from_slice(&0u16.to_be_bytes());
        d.extend_from_slice(&52u16.to_be_bytes());
        d.extend_from_slice(&cp);
        d.extend_from_slice(&[0, 0x21, 0, 2, 0, 0, 0, 0]);
        let f = java_class(&Source::from_mem(d));
        assert!(f.iter().any(|(k, v)| k == "class" && v == "com.x.Yab"));
        assert!(f.iter().any(|(k, v)| k == "major" && v == "52"));
    }

    #[test]
    fn new_parsers_never_panic_on_garbage() {
        let heads: [&[u8]; 10] = [
            b"\x89PNG",
            b"\xff\xd8\xff",
            b"GIF89a",
            b"II*\0",
            b"%PDF-1.4",
            b"\0asm",
            b"SQLite format 3\0",
            b"\xfd7zXZ\0",
            b"\x28\xb5\x2f\xfd",
            b"BZh9",
        ];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut rng = move || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            (state >> 33) as u8
        };
        for head in heads {
            let mut data = head.to_vec();
            while data.len() < 2048 {
                data.push(rng());
            }
            for n in (0..data.len()).step_by(13) {
                let src = Source::from_mem(data[..n].to_vec());
                let _ = for_format(Format::Png, &src);
                let _ = for_format(Format::Jpeg, &src);
                let _ = for_format(Format::Gif, &src);
                let _ = for_format(Format::Tiff, &src);
                let _ = for_format(Format::Pdf, &src);
                let _ = for_format(Format::Wasm, &src);
                let _ = for_format(Format::Sqlite, &src);
                let _ = for_format(Format::Xz, &src);
                let _ = for_format(Format::Zstd, &src);
                let _ = for_format(Format::Bzip2, &src);
                let _ = java_class(&src);
            }
        }
    }
}
