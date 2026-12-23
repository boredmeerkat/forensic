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
use crate::util::*;

pub struct ZipEntry {
    pub name: String,
    pub method: u16,
    pub crc: u32,
    pub comp_size: u64,
    pub uncomp_size: u64,
    pub local_off: u64,
}

pub struct ZipInfo {
    pub entries: usize,
    pub names: Vec<String>,
    pub listing: Option<Vec<String>>,
    pub listing_truncated: bool,
    pub verification_truncated: bool,
    pub comment: Option<String>,
    pub class_major: Option<u16>,
    pub manifest: Vec<(String, String)>,
    pub pom: Vec<(String, String)>,
    pub dist_info: Vec<(String, String)>,
    pub comp_total: u64,
    pub uncomp_total: u64,
    pub encrypted: usize,
    pub suspicious: Vec<String>,
}

#[allow(dead_code)]
pub fn parse(src: &Source) -> Result<ZipInfo, String> {
    parse_with(src, false)
}

pub fn parse_with(src: &Source, list_all: bool) -> Result<ZipInfo, String> {
    let len = src.len();
    if len < 22 {
        return Err("too small for zip".into());
    }
    let tail_len = len.min(65557);
    let tail = src
        .read(len - tail_len, tail_len)
        .map_err(|e| e.to_string())?;
    let mut eocd = None;
    if tail.len() >= 22 {
        for i in (0..=tail.len() - 22).rev() {
            if &tail[i..i + 4] == b"PK\x05\x06" {
                eocd = Some(i);
                break;
            }
        }
    }
    let eocd = eocd.ok_or("no end-of-central-directory record")?;
    let e = &tail[eocd..];
    let mut entries_total = u16le(e, 10) as u64;
    let mut cd_size = u32le(e, 12) as u64;
    let mut cd_off = u32le(e, 16) as u64;
    let comment_len = u16le(e, 20) as usize;
    let comment = if e.len() >= 22 + comment_len && comment_len > 0 {
        Some(String::from_utf8_lossy(&e[22..22 + comment_len]).into_owned())
    } else {
        None
    };

    let needs_zip64 = entries_total == 0xffff || cd_off == 0xffff_ffff || cd_size == 0xffff_ffff;
    if needs_zip64 {
        let search_start = eocd.saturating_sub(20);
        let mut found = false;
        for i in (0..=search_start).rev() {
            if i + 4 <= tail.len() && &tail[i..i + 4] == b"PK\x06\x06" {
                let z = &tail[i..];
                if z.len() >= 56 {
                    entries_total = u64le(z, 32);
                    cd_size = u64le(z, 40);
                    cd_off = u64le(z, 48);
                    found = true;
                }
                break;
            }
        }
        if !found {
            return Err("zip64 archive without zip64 end record".into());
        }
    }

    let cd = src
        .read(cd_off, cd_size.min(256 << 20))
        .map_err(|e| e.to_string())?;
    let mut entries: Vec<ZipEntry> = Vec::new();
    let mut listing: Option<Vec<String>> = list_all.then(Vec::new);
    let mut encrypted = 0usize;
    let mut suspicious: Vec<String> = Vec::new();
    let mut parsed_headers = 0usize;
    let mut o = 0usize;
    while o + 46 <= cd.len() && parsed_headers < 200_000 {
        if &cd[o..o + 4] != b"PK\x01\x02" {
            break;
        }
        parsed_headers += 1;
        let flags = u16le(&cd, o + 8);
        let method = u16le(&cd, o + 10);
        let crc = u32le(&cd, o + 16);
        let comp = u32le(&cd, o + 20);
        let uncomp = u32le(&cd, o + 24);
        let name_len = u16le(&cd, o + 28) as usize;
        let extra_len = u16le(&cd, o + 30) as usize;
        let cmt_len = u16le(&cd, o + 32) as usize;
        let local_off = u32le(&cd, o + 42) as u64;
        let name =
            String::from_utf8_lossy(&cd[o + 46..(o + 46 + name_len).min(cd.len())]).into_owned();
        let mut comp_size = comp as u64;
        let mut uncomp_size = uncomp as u64;
        let mut offset = local_off;
        let mut x = o + 46 + name_len;
        let xend = (x + extra_len).min(cd.len());
        while x + 4 <= xend {
            let tag = u16le(&cd, x);
            let size = u16le(&cd, x + 2) as usize;
            let field = &cd[(x + 4).min(cd.len())..(x + 4 + size).min(cd.len())];
            if tag == 0x0001 {
                let mut p = 0usize;
                if uncomp == 0xffff_ffff && p + 8 <= field.len() {
                    uncomp_size = u64le(field, p);
                    p += 8;
                }
                if comp == 0xffff_ffff && p + 8 <= field.len() {
                    comp_size = u64le(field, p);
                    p += 8;
                }
                if local_off == 0xffff_ffff && p + 8 <= field.len() {
                    offset = u64le(field, p);
                }
                break;
            }
            x += 4 + size;
        }
        if let Some(listing) = &mut listing {
            listing.push(name.clone());
        }
        if flags & 1 != 0 {
            encrypted += 1;
        }
        if method != 0 && method != 8 {
            push_suspicious(
                &mut suspicious,
                format!("unsupported compression method {method}: {name}"),
            );
        }
        if let Some(warning) = path_warning(&name) {
            push_suspicious(&mut suspicious, format!("{warning} entry: {name}"));
            o += 46 + name_len + extra_len + cmt_len;
            continue;
        }
        entries.push(ZipEntry {
            name,
            method,
            crc,
            comp_size,
            uncomp_size,
            local_off: offset,
        });
        o += 46 + name_len + extra_len + cmt_len;
    }

    let verification_truncated = verify_entries(src, &entries, &mut suspicious);

    let mut info = ZipInfo {
        entries: entries_total.max(entries.len() as u64) as usize,
        names: entries.iter().take(500).map(|e| e.name.clone()).collect(),
        listing_truncated: list_all && (entries_total as usize) > parsed_headers,
        verification_truncated,
        listing,
        comment,
        class_major: None,
        manifest: Vec::new(),
        pom: Vec::new(),
        dist_info: Vec::new(),
        comp_total: entries.iter().map(|e| e.comp_size).sum(),
        uncomp_total: entries.iter().map(|e| e.uncomp_size).sum(),
        encrypted,
        suspicious,
    };

    if let Some(cls) = entries
        .iter()
        .find(|e| e.name.ends_with(".class") && !e.name.ends_with("module-info.class"))
    {
        if let Ok(data) = read_entry(src, cls, 64) {
            if data.len() >= 8 && &data[..4] == b"\xca\xfe\xba\xbe" {
                info.class_major = Some(u16be(&data, 6));
            }
        }
    }
    if let Some(mf) = entries.iter().find(|e| {
        e.name.eq_ignore_ascii_case("META-INF/MANIFEST.MF") || e.name == "META-INF/MANIFEST.MF"
    }) {
        if let Ok(data) = read_entry(src, mf, 1 << 20) {
            info.manifest = parse_manifest(&String::from_utf8_lossy(&data));
        }
    }
    if let Some(pom) = entries
        .iter()
        .find(|e| e.name.starts_with("META-INF/maven/") && e.name.ends_with("pom.properties"))
    {
        if let Ok(data) = read_entry(src, pom, 1 << 20) {
            info.pom = parse_properties(&String::from_utf8_lossy(&data));
        }
    }
    if let Some(meta) = entries
        .iter()
        .find(|e| e.name.ends_with(".dist-info/METADATA"))
    {
        if let Ok(data) = read_entry(src, meta, 1 << 20) {
            let text = String::from_utf8_lossy(&data);
            info.dist_info = parse_headers(&text);
        }
    }

    Ok(info)
}

const VERIFY_ENTRIES: usize = 4096;
const VERIFY_BYTES: u64 = 64 << 20;
const MAX_DEFLATE_BLOCKS: usize = 1 << 20;

fn push_suspicious(out: &mut Vec<String>, message: String) {
    if out.len() < 8 {
        out.push(message);
    }
}

fn verify_entries(src: &Source, entries: &[ZipEntry], suspicious: &mut Vec<String>) -> bool {
    let mut budget = VERIFY_BYTES;
    let mut truncated = entries.len() > VERIFY_ENTRIES;
    for entry in entries.iter().take(VERIFY_ENTRIES) {
        let verify_content = entry.comp_size <= budget && entry.uncomp_size <= budget;
        if !verify_content {
            truncated = true;
        }
        if let Err(e) = verify_entry(src, entry, verify_content) {
            push_suspicious(suspicious, format!("integrity check failed: {e}"));
        }
        if verify_content {
            budget = budget.saturating_sub(entry.comp_size.max(entry.uncomp_size));
        }
    }
    truncated
}

fn verify_entry(src: &Source, entry: &ZipEntry, verify_content: bool) -> Result<(), String> {
    let lh = src.read(entry.local_off, 30).map_err(|e| e.to_string())?;
    if lh.len() < 30 || &lh[..4] != b"PK\x03\x04" {
        return Err(format!("bad local header: {}", entry.name));
    }
    let flags = u16le(&lh, 6);
    let local_method = u16le(&lh, 8);
    if local_method != entry.method {
        return Err(format!(
            "local/central method mismatch for {}: {local_method} vs {}",
            entry.name, entry.method
        ));
    }
    let local_crc = u32le(&lh, 14);
    let local_comp = u32le(&lh, 18) as u64;
    let local_uncomp = u32le(&lh, 22) as u64;
    let name_len = u16le(&lh, 26) as u64;
    let name = src
        .read(entry.local_off + 30, name_len)
        .map_err(|e| e.to_string())?;
    let name = String::from_utf8_lossy(&name);
    if name.as_ref() != entry.name {
        return Err(format!(
            "local/central name mismatch: {} vs {}",
            name, entry.name
        ));
    }
    if local_crc != 0 && local_crc != entry.crc {
        return Err(format!(
            "local/central CRC mismatch for {}: {local_crc:08x} vs {:08x}",
            entry.name, entry.crc
        ));
    }
    if flags & 8 == 0 {
        if local_comp != 0 && local_comp != entry.comp_size {
            return Err(format!(
                "local/central compressed size mismatch for {}: {local_comp} vs {}",
                entry.name, entry.comp_size
            ));
        }
        if local_uncomp != 0 && local_uncomp != entry.uncomp_size {
            return Err(format!(
                "local/central uncompressed size mismatch for {}: {local_uncomp} vs {}",
                entry.name, entry.uncomp_size
            ));
        }
    }
    if flags & 1 != 0 || !verify_content {
        return Ok(());
    }
    let cap = usize::try_from(entry.uncomp_size)
        .map_err(|_| format!("entry too large to verify: {}", entry.name))?;
    let data = read_entry(src, entry, cap)?;
    if data.len() as u64 != entry.uncomp_size {
        return Err(format!(
            "uncompressed size mismatch for {}: got {} vs {}",
            entry.name,
            data.len(),
            entry.uncomp_size
        ));
    }
    let actual = hash::crc32(&data);
    if actual != entry.crc {
        return Err(format!(
            "CRC mismatch for {}: actual {actual:08x} vs central {:08x}",
            entry.name, entry.crc
        ));
    }
    Ok(())
}

fn parse_manifest(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut unfolded: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(' ') {
            current.push_str(rest);
            continue;
        }
        if !current.is_empty() {
            unfolded.push(std::mem::take(&mut current));
        }
        current = line.to_string();
    }
    if !current.is_empty() {
        unfolded.push(current);
    }
    for line in unfolded {
        if let Some((k, v)) = line.split_once(": ") {
            let key = k.trim().to_string();
            if [
                "Manifest-Version",
                "Created-By",
                "Build-Jdk",
                "Build-Jdk-Spec",
                "Implementation-Title",
                "Implementation-Version",
                "Implementation-Vendor",
                "Specification-Version",
                "Main-Class",
                "Automatic-Module-Name",
            ]
            .contains(&key.as_str())
            {
                out.push((key, v.trim().to_string()));
            }
        }
    }
    out
}

fn parse_properties(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if ["groupId", "artifactId", "version"].contains(&k.trim()) {
                out.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
    }
    out
}

fn parse_headers(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(": ") {
            if ["Name", "Version", "Summary", "Requires-Python", "Generator"].contains(&k) {
                out.push((k.to_string(), v.trim().to_string()));
            }
        }
    }
    out
}

pub fn read_entry(src: &Source, entry: &ZipEntry, cap: usize) -> Result<Vec<u8>, String> {
    let lh = src.read(entry.local_off, 30).map_err(|e| e.to_string())?;
    if lh.len() < 30 || &lh[..4] != b"PK\x03\x04" {
        return Err("bad local header".into());
    }
    let name_len = u16le(&lh, 26) as u64;
    let extra_len = u16le(&lh, 28) as u64;
    let data_off = entry.local_off + 30 + name_len + extra_len;
    let comp = src
        .read(data_off, entry.comp_size.min(cap as u64 + 1))
        .map_err(|e| e.to_string())?;
    match entry.method {
        0 => Ok(comp[..comp.len().min(cap)].to_vec()),
        8 => {
            let out = inflate(&comp, cap)?;
            Ok(out)
        }
        m => Err(format!("unsupported compression method {m}")),
    }
}

pub fn inflate(data: &[u8], cap: usize) -> Result<Vec<u8>, String> {
    inflate_impl(data, cap, false, MAX_DEFLATE_BLOCKS).map(|(out, _, _)| out)
}

pub fn inflate_partial(data: &[u8], cap: usize) -> Result<(Vec<u8>, usize, bool), String> {
    inflate_impl(data, cap, true, MAX_DEFLATE_BLOCKS)
}

fn inflate_impl(
    data: &[u8],
    cap: usize,
    allow_partial: bool,
    max_blocks: usize,
) -> Result<(Vec<u8>, usize, bool), String> {
    let mut br = BitReader::new(data);
    let mut out: Vec<u8> = Vec::new();
    let mut blocks = 0usize;
    loop {
        if blocks >= max_blocks {
            return Err("too many deflate blocks".into());
        }
        blocks += 1;
        let bfinal = br.bits(1).ok_or("truncated deflate stream")?;
        let btype = br.bits(2).ok_or("truncated deflate stream")?;
        let cap_hit = match btype {
            0 => {
                br.align();
                let len = br.bits(16).ok_or("bad stored block")? as usize;
                let _nlen = br.bits(16).ok_or("bad stored block")?;
                let mut hit = false;
                for _ in 0..len {
                    if out.len() >= cap {
                        hit = true;
                        break;
                    }
                    out.push(br.bits(8).ok_or("truncated stored block")? as u8);
                }
                hit
            }
            1 => {
                let (lit, dist) = fixed_tables()?;
                inflate_block(&mut br, &lit, &dist, &mut out, cap, allow_partial)?
            }
            2 => {
                let (lit, dist) = dynamic_tables(&mut br)?;
                inflate_block(&mut br, &lit, &dist, &mut out, cap, allow_partial)?
            }
            _ => return Err("invalid deflate block type".into()),
        };
        if cap_hit {
            if allow_partial {
                return Ok((out, br.consumed(), false));
            }
            return Err("decompressed size limit exceeded".into());
        }
        if bfinal == 1 {
            return Ok((out, br.consumed(), true));
        }
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    acc: u32,
    nbits: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader {
            data,
            pos: 0,
            acc: 0,
            nbits: 0,
        }
    }

    fn bits(&mut self, n: u32) -> Option<u32> {
        if n == 0 {
            return Some(0);
        }
        while self.nbits < n {
            if self.pos >= self.data.len() {
                return None;
            }
            self.acc |= (self.data[self.pos] as u32) << self.nbits;
            self.pos += 1;
            self.nbits += 8;
        }
        let v = self.acc & ((1u32 << n) - 1);
        self.acc >>= n;
        self.nbits -= n;
        Some(v)
    }

    fn align(&mut self) {
        self.acc = 0;
        self.nbits = 0;
    }

    fn consumed(&self) -> usize {
        self.pos - self.nbits as usize / 8
    }
}

struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Huffman, String> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        let mut offsets = [0u16; 16];
        for l in 1..16 {
            offsets[l] = offsets[l - 1] + counts[l - 1];
        }
        let mut symbols = vec![0u16; lengths.len()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offsets[l as usize] as usize] = sym as u16;
                offsets[l as usize] += 1;
            }
        }
        Ok(Huffman { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader) -> Result<u16, String> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= br.bits(1).ok_or("truncated huffman code")? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                let idx = (index + (code - first)) as usize;
                return self
                    .symbols
                    .get(idx)
                    .copied()
                    .ok_or_else(|| "bad huffman symbol".to_string());
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("invalid huffman code".into())
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn fixed_tables() -> Result<(Huffman, Huffman), String> {
    let mut lit = [0u8; 288];
    for (i, l) in lit.iter_mut().enumerate() {
        *l = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    let dist = [5u8; 30];
    Ok((Huffman::new(&lit)?, Huffman::new(&dist)?))
}

fn dynamic_tables(br: &mut BitReader) -> Result<(Huffman, Huffman), String> {
    let hlit = br.bits(5).ok_or("truncated")? as usize + 257;
    let hdist = br.bits(5).ok_or("truncated")? as usize + 1;
    let hclen = br.bits(4).ok_or("truncated")? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err("invalid dynamic table sizes".into());
    }
    let order = [
        16usize, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut cl_lengths = [0u8; 19];
    for i in 0..hclen {
        cl_lengths[order[i]] = br.bits(3).ok_or("truncated")? as u8;
    }
    let cl = Huffman::new(&cl_lengths)?;
    let mut lengths = vec![0u8; hlit + hdist];
    let mut i = 0usize;
    while i < lengths.len() {
        let sym = cl.decode(br)?;
        match sym {
            0..=15 => {
                lengths[i] = sym as u8;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return Err("repeat with no previous length".into());
                }
                let prev = lengths[i - 1];
                let n = 3 + br.bits(2).ok_or("truncated")? as usize;
                for _ in 0..n {
                    if i >= lengths.len() {
                        break;
                    }
                    lengths[i] = prev;
                    i += 1;
                }
            }
            17 => {
                let n = 3 + br.bits(3).ok_or("truncated")? as usize;
                i = (i + n).min(lengths.len());
            }
            18 => {
                let n = 11 + br.bits(7).ok_or("truncated")? as usize;
                i = (i + n).min(lengths.len());
            }
            _ => return Err("invalid code length symbol".into()),
        }
    }
    let lit = Huffman::new(&lengths[..hlit])?;
    let dist = Huffman::new(&lengths[hlit..])?;
    Ok((lit, dist))
}

fn inflate_block(
    br: &mut BitReader,
    lit: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
    cap: usize,
    allow_partial: bool,
) -> Result<bool, String> {
    loop {
        let sym = lit.decode(br)?;
        match sym {
            0..=255 => {
                if out.len() >= cap {
                    if allow_partial {
                        return Ok(true);
                    }
                    return Err("decompressed size limit exceeded".into());
                }
                out.push(sym as u8);
            }
            256 => return Ok(false),
            257..=285 => {
                let li = (sym - 257) as usize;
                let length = LEN_BASE[li] as usize
                    + br.bits(LEN_EXTRA[li] as u32).ok_or("truncated")? as usize;
                let dsym = dist.decode(br)? as usize;
                if dsym >= 30 {
                    return Err("invalid distance symbol".into());
                }
                let distance = DIST_BASE[dsym] as usize
                    + br.bits(DIST_EXTRA[dsym] as u32).ok_or("truncated")? as usize;
                if distance > out.len() {
                    return Err("distance beyond output".into());
                }
                if out.len() + length > cap {
                    if allow_partial {
                        return Ok(true);
                    }
                    return Err("decompressed size limit exceeded".into());
                }
                let start = out.len() - distance;
                for k in 0..length {
                    let b = out[start + k];
                    out.push(b);
                }
            }
            _ => return Err("invalid literal/length symbol".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STORED: &[u8] = &[1, 10, 0, 245, 255, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65];
    const FIXED: &[u8] = &[
        243, 72, 205, 201, 201, 215, 81, 200, 64, 162, 20, 21, 60, 144, 120, 80, 57, 82, 4, 1,
    ];
    const RAW: &[u8] = &[203, 72, 205, 201, 201, 87, 40, 207, 47, 202, 73, 1, 0];
    const DYNAMIC: &[u8] = &[
        99, 96, 100, 98, 102, 97, 101, 99, 231, 224, 228, 226, 230, 225, 229, 227, 23, 16, 20, 18,
        22, 17, 21, 19, 151, 144, 148, 146, 150, 145, 149, 147, 87, 80, 84, 82, 86, 81, 85, 83,
        215, 208, 212, 210, 214, 209, 213, 211, 55, 48, 52, 50, 54, 49, 53, 51, 183, 176, 180, 178,
        182, 177, 181, 179, 119, 112, 116, 114, 118, 113, 117, 115, 247, 240, 244, 242, 246, 241,
        245, 243, 15, 8, 12, 10, 14, 9, 13, 11, 143, 136, 140, 138, 142, 137, 141, 139, 79, 72, 76,
        74, 78, 73, 77, 75, 207, 200, 204, 202, 206, 201, 205, 203, 47, 40, 44, 42, 46, 41, 45, 43,
        175, 168, 172, 170, 174, 169, 173, 171, 111, 104, 108, 106, 110, 105, 109, 107, 239, 232,
        236, 234, 238, 233, 237, 235, 159, 48, 113, 210, 228, 41, 83, 167, 77, 159, 49, 115, 214,
        236, 57, 115, 231, 205, 95, 176, 112, 209, 226, 37, 75, 151, 45, 95, 177, 114, 213, 234,
        53, 107, 215, 173, 223, 176, 113, 211, 230, 45, 91, 183, 109, 223, 177, 115, 215, 238, 61,
        123, 247, 237, 63, 112, 240, 208, 225, 35, 71, 143, 29, 63, 113, 242, 212, 233, 51, 103,
        207, 157, 191, 112, 241, 210, 229, 43, 87, 175, 93, 191, 113, 243, 214, 237, 59, 119, 239,
        221, 127, 240, 240, 209, 227, 39, 79, 159, 61, 127, 241, 242, 213, 235, 55, 111, 223, 189,
        255, 240, 241, 211, 231, 47, 95, 191, 125, 255, 241, 243, 215, 239, 63, 127, 255, 253, 103,
        24, 245, 255, 136, 246, 63, 0,
    ];

    #[test]
    fn parse_encrypted_and_traversal_flags() {
        fn entry(d: &mut Vec<u8>, name: &[u8], flags: u16, method: u16) {
            d.extend_from_slice(b"PK\x01\x02");
            d.extend_from_slice(&[20, 0, 20, 0]);
            d.extend_from_slice(&flags.to_le_bytes());
            d.extend_from_slice(&method.to_le_bytes());
            d.extend_from_slice(&[0u8; 4]);
            d.extend_from_slice(&[0u8; 12]);
            d.extend_from_slice(&(name.len() as u16).to_le_bytes());
            d.extend_from_slice(&[0u8; 2]);
            d.extend_from_slice(&[0u8; 2]);
            d.extend_from_slice(&[0u8; 8]);
            d.extend_from_slice(&0u32.to_le_bytes());
            d.extend_from_slice(name);
        }
        let mut d = Vec::new();
        entry(&mut d, b"ok.txt", 0, 8);
        entry(&mut d, b"secret.txt", 1, 8);
        entry(&mut d, b"../etc/passwd", 0, 99);
        let cd_size = d.len() as u32;
        d.extend_from_slice(b"PK\x05\x06");
        d.extend_from_slice(&[0u8; 4]);
        d.extend_from_slice(&3u16.to_le_bytes());
        d.extend_from_slice(&3u16.to_le_bytes());
        d.extend_from_slice(&cd_size.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        let info = parse(&Source::from_mem(d)).unwrap();
        assert_eq!(info.entries, 3);
        assert_eq!(info.encrypted, 1);
        assert_eq!(info.names.len(), 2);
        assert!(info.suspicious.iter().any(|s| s.contains("path traversal")));
        assert!(
            info.suspicious
                .iter()
                .any(|s| s.contains("compression method 99"))
        );
    }

    fn local_header(d: &mut Vec<u8>, name: &[u8], flags: u16, method: u16) {
        d.extend_from_slice(b"PK\x03\x04");
        d.extend_from_slice(&20u16.to_le_bytes());
        d.extend_from_slice(&flags.to_le_bytes());
        d.extend_from_slice(&method.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&(name.len() as u16).to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(name);
    }

    #[test]
    fn oversized_entry_does_not_stop_later_metadata_checks() {
        let mut d = Vec::new();
        local_header(&mut d, b"huge.bin", 0, 0);
        d.push(0);
        let later = d.len() as u64;
        local_header(&mut d, b"local.txt", 0, 0);
        d.push(0);
        let entries = vec![
            ZipEntry {
                name: "huge.bin".into(),
                method: 0,
                crc: 0,
                comp_size: VERIFY_BYTES + 1,
                uncomp_size: VERIFY_BYTES + 1,
                local_off: 0,
            },
            ZipEntry {
                name: "central.txt".into(),
                method: 0,
                crc: 0,
                comp_size: 0,
                uncomp_size: 0,
                local_off: later,
            },
        ];
        let mut suspicious = Vec::new();
        let truncated = verify_entries(&Source::from_mem(d), &entries, &mut suspicious);
        assert!(truncated);
        assert!(
            suspicious.iter().any(|s| s.contains("name mismatch")),
            "{suspicious:?}"
        );
    }

    #[test]
    fn budget_exhaustion_still_checks_later_metadata() {
        let mut d = Vec::new();
        local_header(&mut d, b"large.bin", 0, 0);
        d.push(0);
        let later = d.len() as u64;
        local_header(&mut d, b"local.txt", 0, 0);
        d.push(0);
        let entries = vec![
            ZipEntry {
                name: "large.bin".into(),
                method: 0,
                crc: 0,
                comp_size: VERIFY_BYTES,
                uncomp_size: 0,
                local_off: 0,
            },
            ZipEntry {
                name: "central.txt".into(),
                method: 0,
                crc: 0,
                comp_size: 1,
                uncomp_size: 1,
                local_off: later,
            },
        ];
        let mut suspicious = Vec::new();
        let truncated = verify_entries(&Source::from_mem(d), &entries, &mut suspicious);
        assert!(truncated);
        assert!(
            suspicious.iter().any(|s| s.contains("name mismatch")),
            "{suspicious:?}"
        );
    }

    #[test]
    fn encrypted_entry_still_checks_local_metadata() {
        let mut d = Vec::new();
        local_header(&mut d, b"local.txt", 1, 0);
        d.push(0);
        let entries = vec![ZipEntry {
            name: "central.txt".into(),
            method: 0,
            crc: 0,
            comp_size: 0,
            uncomp_size: 0,
            local_off: 0,
        }];
        let mut suspicious = Vec::new();
        let truncated = verify_entries(&Source::from_mem(d), &entries, &mut suspicious);
        assert!(!truncated);
        assert!(
            suspicious.iter().any(|s| s.contains("name mismatch")),
            "{suspicious:?}"
        );
    }

    #[test]
    fn verification_marks_entry_limit() {
        let mut d = Vec::new();
        local_header(&mut d, b"a", 0, 0);
        d.push(0);
        let entries: Vec<ZipEntry> = (0..=VERIFY_ENTRIES)
            .map(|_| ZipEntry {
                name: "a".into(),
                method: 0,
                crc: 0,
                comp_size: 0,
                uncomp_size: 0,
                local_off: 0,
            })
            .collect();
        let mut suspicious = Vec::new();
        let truncated = verify_entries(&Source::from_mem(d), &entries, &mut suspicious);
        assert!(truncated);
        assert!(suspicious.is_empty(), "{suspicious:?}");
    }

    #[test]
    fn full_listing_keeps_all_names_including_traversal() {
        fn entry(d: &mut Vec<u8>, name: &[u8]) {
            d.extend_from_slice(b"PK\x01\x02");
            d.extend_from_slice(&[20, 0, 20, 0]);
            d.extend_from_slice(&0u16.to_le_bytes());
            d.extend_from_slice(&0u16.to_le_bytes());
            d.extend_from_slice(&[0u8; 4]);
            d.extend_from_slice(&[0u8; 12]);
            d.extend_from_slice(&(name.len() as u16).to_le_bytes());
            d.extend_from_slice(&[0u8; 2]);
            d.extend_from_slice(&[0u8; 2]);
            d.extend_from_slice(&[0u8; 8]);
            d.extend_from_slice(&0u32.to_le_bytes());
            d.extend_from_slice(name);
        }
        let mut d = Vec::new();
        for i in 0..520 {
            entry(&mut d, format!("f{i:04}.txt").as_bytes());
        }
        entry(&mut d, b"../evil.txt");
        let total = 521u16;
        let cd_size = d.len() as u32;
        d.extend_from_slice(b"PK\x05\x06");
        d.extend_from_slice(&[0u8; 4]);
        d.extend_from_slice(&total.to_le_bytes());
        d.extend_from_slice(&total.to_le_bytes());
        d.extend_from_slice(&cd_size.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());

        let default = parse(&Source::from_mem(d.clone())).unwrap();
        assert_eq!(default.names.len(), 500);
        assert!(default.listing.is_none());
        assert!(!default.listing_truncated);

        let all = parse_with(&Source::from_mem(d), true).unwrap();
        let listing = all.listing.as_ref().unwrap();
        assert_eq!(listing.len(), 521);
        assert_eq!(listing.last().unwrap(), "../evil.txt");
        assert!(!all.listing_truncated);
        assert_eq!(all.entries, 521);
    }

    #[test]
    fn inflate_stored_block() {
        assert_eq!(inflate(STORED, 1 << 20).unwrap(), vec![b'A'; 10]);
    }

    #[test]
    fn inflate_fixed_block() {
        assert_eq!(
            inflate(FIXED, 1 << 20).unwrap(),
            b"Hello, hello, hello! ".repeat(4)
        );
    }

    #[test]
    fn inflate_dynamic_block() {
        let expect: Vec<u8> = (0u8..=255).cycle().take(768).collect();
        assert_eq!(DYNAMIC.len(), 278);
        assert_eq!(inflate(DYNAMIC, 1 << 20).unwrap(), expect);
    }

    #[test]
    fn inflate_cap_strict_and_partial() {
        assert_eq!(inflate(RAW, 1 << 20).unwrap(), b"hello world");
        assert!(inflate(RAW, 4).is_err());
        let (out, _consumed, complete) = inflate_partial(RAW, 4).unwrap();
        assert_eq!(out, b"hell");
        assert!(!complete);
        let (out, consumed, complete) = inflate_partial(RAW, 1 << 20).unwrap();
        assert_eq!(out, b"hello world");
        assert!(complete);
        assert!(consumed <= RAW.len());
    }

    fn empty_fixed_blocks(n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut acc = 0u32;
        let mut bits = 0u32;
        for i in 0..n {
            let header = if i + 1 == n { 3u32 } else { 2u32 };
            acc |= header << bits;
            bits += 10;
            while bits >= 8 {
                out.push((acc & 0xff) as u8);
                acc >>= 8;
                bits -= 8;
            }
        }
        if bits > 0 {
            out.push(acc as u8);
        }
        out
    }

    #[test]
    fn inflate_block_limit_is_enforced() {
        let final_stream = empty_fixed_blocks(4);
        assert_eq!(
            inflate_impl(&final_stream, 1 << 20, false, 4)
                .unwrap()
                .0
                .len(),
            0
        );
        let over_limit = empty_fixed_blocks(5);
        let err = inflate_impl(&over_limit, 1 << 20, false, 4).unwrap_err();
        assert!(err.contains("deflate blocks"));
    }

    #[test]
    fn inflate_corrupt_never_panics() {
        for i in 0..DYNAMIC.len() {
            let mut b = DYNAMIC.to_vec();
            b[i] ^= 0xff;
            let _ = inflate(&b, 1 << 16);
        }
        for n in 0..DYNAMIC.len() {
            let _ = inflate(&DYNAMIC[..n], 1 << 16);
        }
    }
}
