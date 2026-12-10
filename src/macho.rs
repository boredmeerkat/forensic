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

use crate::go::{self, GoBuild, Mapper};
use crate::hash::{self, Algo};
use crate::source::Source;
use crate::util::*;

pub struct MachOInfo {
    pub bits: u8,
    pub endian: &'static str,
    pub cpu: &'static str,
    pub subtype: String,
    pub filetype: &'static str,
    pub pie: bool,
    pub stack_exec: bool,
    pub uuid: Option<String>,
    pub min_os: Option<String>,
    pub sdk: Option<String>,
    pub source_version: Option<String>,
    pub dylibs: Vec<(String, String)>,
    pub rpaths: Vec<String>,
    pub id_dylib: Option<String>,
    pub go: Option<GoBuild>,
    pub encrypted: Option<u32>,
    pub code_signature: bool,
    pub cdhash: Option<String>,
    pub entry: Option<u64>,
    pub arches: Vec<(String, u64, u64)>,
}

pub fn parse(src: &Source) -> Result<MachOInfo, String> {
    let magic_bytes = src.read(0, 8).map_err(|e| e.to_string())?;
    if magic_bytes.len() < 8 {
        return Err("truncated Mach-O header".into());
    }
    let magic = u32be(&magic_bytes, 0);
    if magic == 0xcafe_babe || magic == 0xcafe_babf {
        return parse_fat(src, magic == 0xcafe_babf);
    }
    parse_thin(src, 0)
}

fn parse_fat(src: &Source, fat64: bool) -> Result<MachOInfo, String> {
    let head = src.read(0, 8).map_err(|e| e.to_string())?;
    let nfat = u32be(&head, 4) as usize;
    if nfat == 0 || nfat > 64 {
        return Err("invalid fat header".into());
    }
    let entry_size = if fat64 { 32u64 } else { 20u64 };
    let mut arches = Vec::new();
    let mut first_offset = None;
    for i in 0..nfat {
        let b = src
            .read(8 + i as u64 * entry_size, entry_size)
            .map_err(|e| e.to_string())?;
        if b.len() < entry_size as usize {
            break;
        }
        let cputype = u32be(&b, 0);
        let (offset, size) = if fat64 {
            (u64be(&b, 8), u64be(&b, 16))
        } else {
            (u32be(&b, 8) as u64, u32be(&b, 12) as u64)
        };
        if first_offset.is_none() {
            first_offset = Some(offset);
        }
        arches.push((cpu_name(cputype).to_string(), offset, size));
    }
    let off = first_offset.ok_or("empty fat binary")?;
    let mut info = parse_thin(src, off)?;
    info.arches = arches;
    Ok(info)
}

fn parse_thin(src: &Source, base: u64) -> Result<MachOInfo, String> {
    let hdr = src.read(base, 32).map_err(|e| e.to_string())?;
    if hdr.len() < 28 {
        return Err("truncated Mach-O header".into());
    }
    let magic = u32be(&hdr, 0);
    let (bits, be) = match magic {
        0xfeed_face => (32u8, false),
        0xcefa_edfe => (32u8, true),
        0xfeed_facf => (64u8, true),
        0xcffa_edfe => (64u8, false),
        _ => return Err(format!("unknown Mach-O magic {magic:#x}")),
    };
    let r32 = |b: &[u8], o: usize| if be { u32be(b, o) } else { u32le(b, o) };
    let r64 = |b: &[u8], o: usize| if be { u64be(b, o) } else { u64le(b, o) };

    let cputype = r32(&hdr, 4);
    let cpusubtype = r32(&hdr, 8);
    let filetype = r32(&hdr, 12);
    let ncmds = r32(&hdr, 16) as usize;
    let sizeofcmds = r32(&hdr, 20) as usize;
    let flags = r32(&hdr, 24);
    if ncmds > 65536 || sizeofcmds > 64 << 20 {
        return Err("implausible Mach-O load command counts".into());
    }

    let lc_off = base
        .checked_add(if bits == 64 { 32 } else { 28 })
        .ok_or("Mach-O load command offset overflow")?;
    let lc = src
        .read(lc_off, sizeofcmds as u64)
        .map_err(|e| e.to_string())?;

    let mut info = MachOInfo {
        bits,
        endian: if be { "big" } else { "little" },
        cpu: cpu_name(cputype),
        subtype: cpu_subtype(cputype, cpusubtype),
        filetype: filetype_name(filetype),
        pie: flags & 0x20_0000 != 0,
        stack_exec: flags & 0x2_0000 != 0,
        uuid: None,
        min_os: None,
        sdk: None,
        source_version: None,
        dylibs: Vec::new(),
        rpaths: Vec::new(),
        id_dylib: None,
        go: None,
        encrypted: None,
        code_signature: false,
        cdhash: None,
        entry: None,
        arches: Vec::new(),
    };

    let mut segments: Vec<(u64, u64, u64, u64)> = Vec::new();
    let mut go_buildinfo: Option<(u64, u64)> = None;
    let mut code_sig: Option<(u64, u64)> = None;
    let mut o = 0usize;
    for _ in 0..ncmds {
        if o + 8 > lc.len() {
            break;
        }
        let cmd = r32(&lc, o);
        let cmdsize = r32(&lc, o + 4) as usize;
        if cmdsize < 8 || o + cmdsize > lc.len() {
            break;
        }
        let body = &lc[o..o + cmdsize];
        match cmd & 0x7fff_ffff {
            0x1 | 0x19 if cmd & 0x7fff_ffff == 0x19 || bits == 32 => {
                let (vmaddr, filesize_off, fileoff) = if bits == 64 {
                    (r64(body, 24), r64(body, 48), r64(body, 40))
                } else {
                    (
                        r32(body, 24) as u64,
                        r32(body, 44) as u64,
                        r32(body, 36) as u64,
                    )
                };
                let nsects_off = if bits == 64 { 64 } else { 48 };
                let nsects = r32(body, nsects_off) as usize;
                segments.push((vmaddr, filesize_off, fileoff, base));
                let mut so = if bits == 64 { 72 } else { 56 };
                for _ in 0..nsects.min(4096) {
                    let sec_size = if bits == 64 { 80 } else { 68 };
                    if so + sec_size > body.len() {
                        break;
                    }
                    let sectname = String::from_utf8_lossy(&body[so..so + 16])
                        .trim_end_matches('\0')
                        .trim()
                        .to_string();
                    if sectname == "__go_buildinfo" {
                        let soff = if bits == 64 {
                            r32(body, so + 48) as u64
                        } else {
                            r32(body, so + 40) as u64
                        };
                        let ssize = if bits == 64 {
                            r64(body, so + 40)
                        } else {
                            r32(body, so + 36) as u64
                        };
                        go_buildinfo = Some((soff, ssize));
                    }
                    so += sec_size;
                }
            }
            0xc | 0x18 | 0x1f | 0x20 | 0xd => {
                let name_off = r32(body, 8) as usize;
                let name = cstr_at(body, name_off);
                let cur_ver = r32(body, 12);
                let compat = r32(body, 16);
                let ver = format!(
                    "{}.{}.{}",
                    cur_ver >> 16,
                    (cur_ver >> 8) & 0xff,
                    cur_ver & 0xff
                );
                let _ = compat;
                if cmd & 0x7fff_ffff == 0xd {
                    info.id_dylib = Some(name);
                } else if !name.is_empty() {
                    info.dylibs.push((name, ver));
                }
            }
            0x1c => {
                let off = r32(body, 8) as usize;
                let p = cstr_at(body, off);
                if !p.is_empty() {
                    info.rpaths.push(p);
                }
            }
            0x1b => {
                if body.len() >= 24 {
                    info.uuid = Some(hex(&body[8..24]));
                }
            }
            0x32 => {
                if body.len() >= 24 {
                    let platform = r32(body, 8);
                    let minos = r32(body, 12);
                    let sdk = r32(body, 16);
                    info.min_os = Some(format!(
                        "{} {}",
                        platform_name(platform),
                        unpack_version(minos)
                    ));
                    if sdk != 0 {
                        info.sdk = Some(format!("SDK {}", unpack_version(sdk)));
                    }
                }
            }
            0x24 | 0x25 | 0x2f | 0x30 => {
                if body.len() >= 16 {
                    let name = match cmd & 0x7fff_ffff {
                        0x24 => "macOS",
                        0x25 => "iOS",
                        0x2f => "tvOS",
                        _ => "watchOS",
                    };
                    info.min_os = Some(format!("{name} {}", unpack_version(r32(body, 8))));
                    let sdk = r32(body, 12);
                    if sdk != 0 {
                        info.sdk = Some(format!("SDK {}", unpack_version(sdk)));
                    }
                }
            }
            0x2a => {
                if body.len() >= 16 {
                    let v = r64(body, 8);
                    info.source_version = Some(format!(
                        "{}.{}.{}.{}.{}",
                        (v >> 40) & 0xff_ffff,
                        (v >> 30) & 0x3ff,
                        (v >> 20) & 0x3ff,
                        (v >> 10) & 0x3ff,
                        v & 0x3ff
                    ));
                }
            }
            0x28 => {
                if body.len() >= 24 {
                    info.entry = Some(r64(body, 8));
                }
            }
            0x1d => {
                if body.len() >= 16 {
                    let dataoff = r32(body, 8) as u64;
                    let datasize = r32(body, 12) as u64;
                    info.code_signature = datasize > 0;
                    if datasize > 0 {
                        code_sig = Some((dataoff, datasize));
                    }
                }
            }
            0x21 | 0x2c => {
                if body.len() >= 20 {
                    let cryptid = r32(body, 16);
                    if cryptid != 0 {
                        info.encrypted = Some(cryptid);
                    }
                }
            }
            _ => {}
        }
        o += cmdsize;
    }

    if let Some((dataoff, datasize)) = code_sig
        && (12..=64 << 20).contains(&datasize)
        && let Some(blob_off) = base.checked_add(dataoff)
        && let Ok(blob) = src.read(blob_off, datasize)
        && blob.len() >= 12
        && u32be(&blob, 0) == 0xfade_0cc0
    {
        let count = u32be(&blob, 8) as usize;
        for i in 0..count.min(128) {
            let Some(eo) = i
                .checked_mul(8)
                .and_then(|delta| 12usize.checked_add(delta))
            else {
                break;
            };
            let Some(eo_end) = eo.checked_add(8) else {
                break;
            };
            if eo_end > blob.len() {
                break;
            }
            let btype = u32be(&blob, eo);
            let boff = u32be(&blob, eo + 4) as usize;
            let Some(boff_end) = boff.checked_add(8) else {
                continue;
            };
            if btype != 0 || boff_end > blob.len() {
                continue;
            }
            let blen = u32be(&blob, boff + 4) as usize;
            let Some(blob_end) = boff.checked_add(blen) else {
                continue;
            };
            if blen < 8 || blob_end > blob.len() {
                continue;
            }
            if u32be(&blob, boff) == 0xfade_0c02 {
                let h = hash::oneshot(Algo::Sha256, &blob[boff..blob_end]);
                info.cdhash = Some(h[..40].to_string());
            }
        }
    }

    let map_va: Box<dyn Fn(u64) -> Option<u64>> = Box::new(move |va: u64| -> Option<u64> {
        for (vmaddr, filesize, fileoff, segbase) in segments.iter().copied() {
            if va >= vmaddr && va < vmaddr.saturating_add(filesize.max(1)) {
                let delta = va - vmaddr;
                if delta < filesize {
                    return segbase
                        .checked_add(fileoff)
                        .and_then(|base| base.checked_add(delta));
                }
            }
        }
        None
    });

    let mut ranges: Vec<(u64, u64)> = Vec::new();
    if let Some((off, size)) = go_buildinfo
        && size > 0
        && let Some(end) = off.checked_add(size)
    {
        ranges.push((off, end));
    }
    if src.len() <= 512 << 20 && go::looks_go(src) {
        ranges.push((0, src.len()));
    }
    info.go = go::find_and_parse_multi(src, &ranges, &map_va as &Mapper);

    Ok(info)
}

fn unpack_version(v: u32) -> String {
    format!("{}.{}.{}", v >> 16, (v >> 8) & 0xff, v & 0xff)
}

fn cpu_name(c: u32) -> &'static str {
    match c & 0x00ff_ffff | (c & 0xff00_0000) {
        7 => "x86",
        0x0100_0007 => "x86-64",
        12 => "arm",
        0x0100_000c => "arm64",
        18 => "ppc",
        0x0100_0012 => "ppc64",
        _ => match c {
            0x0100_0007 => "x86-64",
            0x0100_000c => "arm64",
            0x0100_0012 => "ppc64",
            _ => "unknown",
        },
    }
}

fn cpu_subtype(c: u32, sub: u32) -> String {
    let s = sub & 0x00ff_ffff;
    match c {
        0x0100_0007 => match s {
            3 => "x86-64 (Haswell)".into(),
            8 => "x86-64 (Skylake)".into(),
            _ => "x86-64".into(),
        },
        0x0100_000c => match s {
            1 => "arm64 (v8)".into(),
            2 => "arm64 (arm64e)".into(),
            _ => "arm64".into(),
        },
        7 => match s {
            3 => "i386 (486)".into(),
            _ => "i386".into(),
        },
        12 => "arm".into(),
        _ => format!("subtype {s}"),
    }
}

fn filetype_name(t: u32) -> &'static str {
    match t {
        1 => "relocatable object",
        2 => "executable",
        3 => "fixed vm library",
        4 => "core dump",
        5 => "preload executable",
        6 => "dynamic library",
        8 => "bundle",
        9 => "dynamic library stub",
        10 => "debug symbols",
        11 => "kext bundle",
        12 => "fileset",
        _ => "unknown",
    }
}

fn platform_name(p: u32) -> &'static str {
    match p {
        1 => "macOS",
        2 => "iOS",
        3 => "tvOS",
        4 => "watchOS",
        5 => "bridgeOS",
        6 => "macCatalyst",
        7 => "iOS-simulator",
        8 => "tvOS-simulator",
        9 => "watchOS-simulator",
        10 => "driverKit",
        11 => "visionOS",
        12 => "visionOS-simulator",
        _ => "unknown-platform",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cdhash_from_code_directory() {
        let blob_off = 48u32;
        let mut cd = 0xfade0c02u32.to_be_bytes().to_vec();
        cd.extend_from_slice(&16u32.to_be_bytes());
        cd.extend_from_slice(&[0u8; 8]);
        let sb_len = (20 + cd.len()) as u32;
        let mut d = 0xfeedfacfu32.to_le_bytes().to_vec();
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&2u32.to_le_bytes());
        d.extend_from_slice(&1u32.to_le_bytes());
        d.extend_from_slice(&16u32.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&[0u8; 4]);
        d.extend_from_slice(&0x1du32.to_le_bytes());
        d.extend_from_slice(&16u32.to_le_bytes());
        d.extend_from_slice(&blob_off.to_le_bytes());
        d.extend_from_slice(&sb_len.to_le_bytes());
        d.extend_from_slice(&0xfade0cc0u32.to_be_bytes());
        d.extend_from_slice(&sb_len.to_be_bytes());
        d.extend_from_slice(&1u32.to_be_bytes());
        d.extend_from_slice(&0u32.to_be_bytes());
        d.extend_from_slice(&20u32.to_be_bytes());
        d.extend_from_slice(&cd);
        let info = parse(&Source::from_mem(d)).unwrap();
        assert!(info.code_signature);
        let want = hash::oneshot(Algo::Sha256, &cd);
        assert_eq!(info.cdhash.as_deref(), Some(&want[..40]));
    }

    #[test]
    fn fat64_arch_table_is_parsed() {
        let thin = 4096usize;
        let mut d = vec![0u8; thin + 32];
        d[0..4].copy_from_slice(&0xcafe_babfu32.to_be_bytes());
        d[4..8].copy_from_slice(&1u32.to_be_bytes());
        d[8..12].copy_from_slice(&0x0100_000cu32.to_be_bytes());
        d[16..24].copy_from_slice(&(thin as u64).to_be_bytes());
        d[24..32].copy_from_slice(&32u64.to_be_bytes());
        d[thin..thin + 4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        let info = parse(&Source::from_mem(d)).unwrap();
        assert_eq!(info.bits, 64);
        assert_eq!(info.arches.len(), 1);
        assert_eq!(info.arches[0].1, thin as u64);
    }

    #[test]
    fn cdhash_absent_without_code_signature() {
        let mut d = 0xfeedfacfu32.to_le_bytes().to_vec();
        d.extend_from_slice(&[0u8; 24]);
        d.extend_from_slice(&[0u8; 4]);
        let info = parse(&Source::from_mem(d)).unwrap();
        assert!(!info.code_signature);
        assert!(info.cdhash.is_none());
    }
}
