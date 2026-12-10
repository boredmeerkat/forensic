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
use crate::scan::entropy_histogram;
use crate::source::Source;
use crate::util::*;

pub struct Section {
    pub name: String,
    pub vaddr: u32,
    pub vsize: u32,
    pub raw_off: u32,
    pub raw_size: u32,
    pub characteristics: u32,
    pub entropy: f64,
}

pub struct LoadConfig {
    pub security_cookie: bool,
    pub seh_table: bool,
    pub cfg: bool,
}

pub struct RichInfo {
    pub key: u32,
    pub entries: Vec<(u16, u16, u32)>,
    pub checksum_ok: bool,
}

pub struct PeInfo {
    pub machine: &'static str,
    pub bits: u8,
    pub subsystem: &'static str,
    pub timestamp: u32,
    pub dll: bool,
    pub entry: u64,
    pub image_base: u64,
    pub sections: Vec<Section>,
    pub imports: Vec<(String, usize)>,
    pub delay_imports: Vec<String>,
    pub exports: Option<(String, usize)>,
    pub clr: Option<String>,
    pub version_info: Vec<(String, String)>,
    pub go: Option<GoBuild>,
    pub overlay: u64,
    pub signed: bool,
    pub pdb_path: Option<String>,
    pub pdb_guid: Option<String>,
    pub pdb_age: Option<u32>,
    pub rich: Option<RichInfo>,
    pub load_config: Option<LoadConfig>,
    pub nx: bool,
    pub aslr: bool,
    pub cfg_flag: bool,
    pub high_entropy_va: bool,
    pub suspicious_sections: Vec<String>,
    pub coff_symbols: u32,
    pub tls_callbacks: Option<usize>,
    pub checksum_ok: Option<bool>,
    pub cert_sha256: Option<String>,
}

const DIR_EXPORT: usize = 0;
const DIR_IMPORT: usize = 1;
const DIR_RESOURCE: usize = 2;
const DIR_CERT: usize = 4;
const DIR_DEBUG: usize = 6;
const DIR_TLS: usize = 9;
const DIR_LOAD_CONFIG: usize = 10;
const DIR_DELAY_IMPORT: usize = 13;
const DIR_CLR: usize = 14;

pub fn parse(src: &Source) -> Result<PeInfo, String> {
    let head = src.read(0, 0x40).map_err(|e| e.to_string())?;
    if head.len() < 0x40 || !head.starts_with(b"MZ") {
        return Err("not an MZ file".into());
    }
    let pe_off = u32le(&head, 0x3c) as u64;
    let sig = src.read(pe_off, 24).map_err(|e| e.to_string())?;
    if sig.len() < 24 || &sig[..4] != b"PE\0\0" {
        return Err("missing PE signature".into());
    }
    let machine_num = u16le(&sig, 4);
    let num_sections = u16le(&sig, 6) as usize;
    let timestamp = u32le(&sig, 8);
    let ptr_symtab = u32le(&sig, 12);
    let num_syms = u32le(&sig, 16);
    let opt_size = u16le(&sig, 20) as usize;
    let characteristics = u16le(&sig, 22);

    let opt_off = pe_off + 24;
    let opt = src
        .read(opt_off, opt_size.min(4096) as u64)
        .map_err(|e| e.to_string())?;
    if opt.len() < 96 {
        return Err("truncated optional header".into());
    }
    let magic = u16le(&opt, 0);
    let (bits, dd_off) = match magic {
        0x10b => (32u8, 96usize),
        0x20b => (64u8, 112usize),
        _ => return Err(format!("unknown optional header magic {magic:#x}")),
    };
    let entry = u32le(&opt, 16) as u64;
    let image_base = if bits == 64 {
        u64le(&opt, 24)
    } else {
        u32le(&opt, 28) as u64
    };
    let subsystem = u16le(&opt, 68);
    let dllchar = u16le(&opt, 70);
    let num_dirs = u32le(&opt, if bits == 64 { 108 } else { 92 }) as usize;

    let mut dirs: Vec<(u32, u32)> = Vec::new();
    for i in 0..num_dirs.min(16) {
        let o = dd_off + i * 8;
        if o + 8 > opt.len() {
            break;
        }
        dirs.push((u32le(&opt, o), u32le(&opt, o + 4)));
    }
    let dir = |i: usize| -> (u32, u32) { dirs.get(i).copied().unwrap_or((0, 0)) };

    let mut sections: Vec<Section> = Vec::new();
    for i in 0..num_sections.min(4096) {
        let off = opt_off + opt_size as u64 + i as u64 * 40;
        let b = match src.read(off, 40) {
            Ok(b) if b.len() == 40 => b,
            _ => break,
        };
        let mut name = String::from_utf8_lossy(&b[..8])
            .trim_end_matches('\0')
            .trim()
            .to_string();
        if let Some(rest) = name.strip_prefix('/') {
            if let Ok(n) = rest.parse::<u64>() {
                let strtab_start = ptr_symtab as u64 + num_syms as u64 * 18;
                if let Ok(resolved) = src.read_string(strtab_start + n, 256) {
                    if !resolved.is_empty() && resolved.len() <= 128 {
                        name = resolved;
                    }
                }
            }
        }
        let vsize = u32le(&b, 8);
        let vaddr = u32le(&b, 12);
        let raw_size = u32le(&b, 16);
        let raw_off = u32le(&b, 20);
        let chars = u32le(&b, 36);
        let mut entropy = 0.0;
        if raw_size > 0 && raw_off > 0 && raw_size <= 128 << 20 {
            if let Ok(data) = src.read(raw_off as u64, raw_size as u64) {
                if !data.is_empty() {
                    let (_, e) = entropy_histogram(&data);
                    entropy = e;
                }
            }
        }
        sections.push(Section {
            name,
            vaddr,
            vsize,
            raw_off,
            raw_size,
            characteristics: chars,
            entropy,
        });
    }

    let rva_to_off = |rva: u32| -> Option<u64> {
        for s in &sections {
            let span = s.vsize.max(s.raw_size);
            if rva >= s.vaddr && (rva - s.vaddr) < span {
                let delta = (rva - s.vaddr) as u64;
                if delta < s.raw_size as u64 {
                    return Some(s.raw_off as u64 + delta);
                }
            }
        }
        if rva < 0x1000 {
            return Some(rva as u64);
        }
        None
    };

    let mut imports: Vec<(String, usize)> = Vec::new();
    let (imp_rva, imp_size) = dir(DIR_IMPORT);
    if imp_rva != 0 {
        if let Some(base) = rva_to_off(imp_rva) {
            let bytes = src
                .read(base, imp_size.min(1 << 20) as u64)
                .unwrap_or_default();
            for i in 0..64.min(bytes.len() / 20) {
                let o = i * 20;
                let oft = u32le(&bytes, o);
                let name_rva = u32le(&bytes, o + 12);
                let first_thunk = u32le(&bytes, o + 16);
                if oft == 0 && name_rva == 0 && first_thunk == 0 {
                    break;
                }
                if name_rva == 0 {
                    continue;
                }
                if let Some(noff) = rva_to_off(name_rva) {
                    let dll = src.read_string(noff, 256).unwrap_or_default();
                    if dll.is_empty() {
                        continue;
                    }
                    let mut count = 0usize;
                    let thunk_rva = if oft != 0 { oft } else { first_thunk };
                    if thunk_rva != 0 {
                        if let Some(toff) = rva_to_off(thunk_rva) {
                            let step = if bits == 64 { 8u64 } else { 4 };
                            let mut t = toff;
                            for _ in 0..100_000 {
                                let w = match src.read(t, step) {
                                    Ok(w) if w.len() as u64 == step => {
                                        if bits == 64 {
                                            u64le(&w, 0)
                                        } else {
                                            u32le(&w, 0) as u64
                                        }
                                    }
                                    _ => break,
                                };
                                if w == 0 {
                                    break;
                                }
                                if bits == 64 && w & (1 << 63) != 0 {
                                    count += 1;
                                } else {
                                    count += 1;
                                }
                                t += step;
                            }
                        }
                    }
                    imports.push((dll, count));
                    if imports.len() >= 512 {
                        break;
                    }
                }
            }
        }
    }

    let mut delay_imports = Vec::new();
    let (dimp_rva, dimp_size) = dir(DIR_DELAY_IMPORT);
    if dimp_rva != 0 {
        if let Some(base) = rva_to_off(dimp_rva) {
            let bytes = src
                .read(base, dimp_size.min(1 << 20) as u64)
                .unwrap_or_default();
            for i in 0..64.min(bytes.len() / 32) {
                let o = i * 32;
                let name_rva = u32le(&bytes, o + 4);
                if name_rva == 0 {
                    break;
                }
                if let Some(noff) = rva_to_off(name_rva) {
                    let dll = src.read_string(noff, 256).unwrap_or_default();
                    if !dll.is_empty() {
                        delay_imports.push(dll);
                    }
                }
            }
        }
    }

    let mut tls_callbacks = None;
    let (tls_rva, tls_size) = dir(DIR_TLS);
    let tls_min = if bits == 64 { 40 } else { 24 };
    if tls_rva != 0 && (tls_size as usize) >= tls_min {
        if let Some(off) = rva_to_off(tls_rva) {
            if let Ok(b) = src.read(off, tls_min as u64) {
                if b.len() == tls_min {
                    let callbacks_va = if bits == 64 {
                        u64le(&b, 24)
                    } else {
                        u32le(&b, 12) as u64
                    };
                    if callbacks_va != 0 {
                        if let Some(rva) = callbacks_va.checked_sub(image_base) {
                            if let Some(coff) = rva_to_off(rva as u32) {
                                let step = if bits == 64 { 8u64 } else { 4 };
                                let mut count = 0usize;
                                let mut t = coff;
                                for _ in 0..64 {
                                    let w = match src.read(t, step) {
                                        Ok(w) if w.len() as u64 == step => {
                                            if bits == 64 {
                                                u64le(&w, 0)
                                            } else {
                                                u32le(&w, 0) as u64
                                            }
                                        }
                                        _ => break,
                                    };
                                    if w == 0 {
                                        break;
                                    }
                                    count += 1;
                                    t += step;
                                }
                                tls_callbacks = Some(count);
                            }
                        }
                    } else {
                        tls_callbacks = Some(0);
                    }
                }
            }
        }
    }

    let mut exports = None;
    let (exp_rva, _) = dir(DIR_EXPORT);
    if exp_rva != 0 {
        if let Some(off) = rva_to_off(exp_rva) {
            if let Ok(b) = src.read(off, 40) {
                if b.len() == 40 {
                    let name_rva = u32le(&b, 12);
                    let num_names = u32le(&b, 24) as usize;
                    let name = rva_to_off(name_rva)
                        .and_then(|no| src.read_string(no, 256).ok())
                        .unwrap_or_default();
                    exports = Some((name, num_names.min(1_000_000)));
                }
            }
        }
    }

    let mut clr = None;
    let (clr_rva, clr_size) = dir(DIR_CLR);
    if clr_rva != 0 && clr_size >= 16 {
        if let Some(off) = rva_to_off(clr_rva) {
            if let Ok(hdr) = src.read(off, 16) {
                if hdr.len() == 16 {
                    let major = u16le(&hdr, 4);
                    let minor = u16le(&hdr, 6);
                    let md_rva = u32le(&hdr, 8);
                    let mut version = None;
                    if let Some(md_off) = rva_to_off(md_rva) {
                        if let Ok(root) = src.read(md_off, 16) {
                            if root.len() == 16 && u32le(&root, 0) == 0x424a_5342 {
                                let vlen = u32le(&root, 12) as usize;
                                if vlen > 0 && vlen < 256 {
                                    if let Ok(v) = src.read(md_off + 16, vlen as u64) {
                                        version = Some(cstr(&v));
                                    }
                                }
                            }
                        }
                    }
                    clr = Some(match version {
                        Some(v) => format!("v{major}.{minor} ({v})"),
                        None => format!("v{major}.{minor}"),
                    });
                }
            }
        }
    }

    let mut version_info = Vec::new();
    let (res_rva, res_size) = dir(DIR_RESOURCE);
    if res_rva != 0 && res_size > 0 {
        if let Some(off) = rva_to_off(res_rva) {
            if let Ok(data) = src.read(off, res_size.min(32 << 20) as u64) {
                version_info = scan_version_resources(&data);
            }
        }
    }

    let mut pdb_path = None;
    let mut pdb_guid = None;
    let mut pdb_age = None;
    let (dbg_rva, dbg_size) = dir(DIR_DEBUG);
    if dbg_rva != 0 && dbg_size >= 28 {
        if let Some(off) = rva_to_off(dbg_rva) {
            if let Ok(b) = src.read(off, (dbg_size.min(1 << 20)) as u64) {
                for i in 0..(b.len() / 28).min(64) {
                    let o = i * 28;
                    let dtype = u32le(&b, o + 12);
                    let raw_ptr = u32le(&b, o + 24);
                    if dtype == 2 && raw_ptr != 0 {
                        if let Ok(cv) = src.read(raw_ptr as u64, 512) {
                            if cv.len() > 24 && &cv[..4] == b"RSDS" {
                                pdb_path = Some(cstr(&cv[24..]));
                                pdb_guid = Some(format_guid(&cv[4..20]));
                                pdb_age = Some(u32le(&cv, 20));
                            }
                        }
                    }
                }
            }
        }
    }

    let mut load_config = None;
    let (lc_rva, lc_size) = dir(DIR_LOAD_CONFIG);
    if lc_rva != 0 && lc_size >= 0x60 {
        if let Some(off) = rva_to_off(lc_rva) {
            if let Ok(b) = src.read(off, lc_size.min(0x200) as u64) {
                let (cookie_off, seh_off, guard_off) = if bits == 64 {
                    (0x58usize, 0x60usize, 0x90usize)
                } else {
                    (0x3cusize, 0x40usize, 0x58usize)
                };
                let cookie = if bits == 64 {
                    u64le(&b, cookie_off) != 0
                } else {
                    u32le(&b, cookie_off) != 0
                };
                let seh = if bits == 64 {
                    u64le(&b, seh_off) != 0
                } else {
                    u32le(&b, seh_off) != 0
                };
                let guard_flags = u32le(&b, guard_off);
                load_config = Some(LoadConfig {
                    security_cookie: cookie,
                    seh_table: seh,
                    cfg: guard_flags & 0x500 != 0,
                });
            }
        }
    }

    let mut overlay = 0u64;
    let mut last_end = 0u64;
    for s in &sections {
        let end = s.raw_off as u64 + s.raw_size as u64;
        if end > last_end {
            last_end = end;
        }
    }
    let (cert_off, cert_size) = dir(DIR_CERT);
    let mut content_end = last_end;
    let mut coff_symbols = 0u32;
    if ptr_symtab != 0 && num_syms > 0 && ptr_symtab as u64 >= last_end {
        coff_symbols = num_syms;
        let mut sym_end = ptr_symtab as u64 + num_syms as u64 * 18;
        if let Ok(sz) = src.read(sym_end, 4) {
            if sz.len() == 4 {
                let strsz = u32le(&sz, 0) as u64;
                if (4..64 << 20).contains(&strsz) {
                    sym_end += strsz;
                }
            }
        }
        content_end = content_end.max(sym_end);
    }
    if cert_off != 0 && cert_size != 0 {
        content_end = content_end.max(cert_off as u64 + cert_size as u64);
    }
    if src.len() > content_end {
        overlay = src.len() - content_end;
    }
    let cert_sha256 = if cert_off != 0 && cert_size > 0 && cert_size <= 32 << 20 {
        src.read(cert_off as u64, cert_size as u64)
            .ok()
            .filter(|b| b.len() >= 8)
            .map(|b| hash::oneshot(Algo::Sha256, &b))
    } else {
        None
    };

    let stored_checksum = u32le(&opt, 64);
    let checksum_ok = if stored_checksum == 0 {
        None
    } else {
        compute_pe_checksum(src, opt_off + 64).map(|c| c == stored_checksum)
    };

    let mut suspicious_sections = Vec::new();
    for s in &sections {
        let debug_info = s.name.starts_with(".debug")
            || s.name.starts_with(".zdebug")
            || s.name.starts_with(".symtab")
            || s.name.starts_with(".strtab")
            || s.name.starts_with(".stab");
        let we = s.characteristics & 0x8000_0000 != 0 && s.characteristics & 0x2000_0000 != 0;
        if !debug_info && s.entropy > 7.2 && s.raw_size as u64 > 4096 {
            suspicious_sections.push(format!(
                "{} (high entropy {:.2}, possibly packed/encrypted)",
                s.name, s.entropy
            ));
        } else if we {
            suspicious_sections.push(format!("{} (writable and executable)", s.name));
        }
        if s.name.starts_with("UPX") || s.name == ".packed" {
            suspicious_sections.push(format!("{} (packer section)", s.name));
        }
    }

    let mut search_ranges: Vec<(u64, u64)> = [".rdata", ".data"]
        .iter()
        .filter_map(|name| {
            sections
                .iter()
                .find(|s| s.name == *name && s.raw_size > 0)
                .map(|s| (s.raw_off as u64, s.raw_off as u64 + s.raw_size as u64))
        })
        .collect();
    if src.len() <= 512 << 20 && go::looks_go(src) {
        search_ranges.push((0, src.len()));
    }
    let map_va: Box<dyn Fn(u64) -> Option<u64>> = Box::new(move |va: u64| -> Option<u64> {
        if va < 0x10000 {
            return None;
        }
        let rva = va.checked_sub(image_base)? as u32;
        rva_to_off(rva)
    });
    let go = go::find_and_parse_multi(src, &search_ranges, &map_va as &Mapper);
    drop(map_va);
    let go = go.filter(|g| g.version.starts_with("go1.") || g.version.starts_with("go"));

    let aslr = dllchar & 0x0040 != 0;
    let high_entropy_va = dllchar & 0x0020 != 0;
    let nx = dllchar & 0x0100 != 0;
    let cfg_flag = dllchar & 0x4000 != 0;

    let mach = match machine_num {
        0x14c => "i386",
        0x8664 => "x86-64",
        0x1c0 | 0x1c4 => "arm",
        0xaa64 => "aarch64",
        0x1c2 | 0x1c3 => "thumb",
        0x200 => "ia64",
        0x5032 => "riscv32",
        0x5064 => "riscv64",
        0x6264 => "loongarch64",
        _ => "unknown",
    };

    let subsystem_name = match subsystem {
        1 => "native",
        2 => "gui",
        3 => "console",
        7 => "posix",
        9 => "windows-ce",
        10 => "efi-application",
        14 => "xbox",
        16 => "windows-boot",
        _ => "unknown",
    };

    let rich = parse_rich(src, pe_off);

    Ok(PeInfo {
        machine: mach,
        bits,
        subsystem: subsystem_name,
        timestamp,
        dll: characteristics & 0x2000 != 0,
        entry,
        image_base,
        sections,
        imports,
        delay_imports,
        exports,
        clr,
        version_info,
        go,
        overlay,
        signed: cert_size > 0,
        pdb_path,
        pdb_guid,
        pdb_age,
        rich,
        load_config,
        nx,
        aslr,
        cfg_flag,
        high_entropy_va,
        suspicious_sections,
        coff_symbols,
        tls_callbacks,
        checksum_ok,
        cert_sha256,
    })
}

fn compute_pe_checksum(src: &Source, cs_off: u64) -> Option<u32> {
    let len = src.len();
    if len > u32::MAX as u64 {
        return None;
    }
    const CHUNK: u64 = 1 << 20;
    let mut sum: u64 = 0;
    let mut pos = 0u64;
    while pos < len {
        let n = ((len - pos).min(CHUNK)) as usize;
        let mut buf = src.read(pos, n as u64).ok()?;
        if buf.len() != n {
            return None;
        }
        for (i, b) in buf.iter_mut().enumerate() {
            let abs = pos + i as u64;
            if abs >= cs_off && abs < cs_off + 4 {
                *b = 0;
            }
        }
        let mut i = 0usize;
        while i + 1 < buf.len() {
            sum += u16::from_le_bytes([buf[i], buf[i + 1]]) as u64;
            sum = (sum & 0xffff) + (sum >> 16);
            i += 2;
        }
        if i < buf.len() {
            sum += buf[i] as u64;
            sum = (sum & 0xffff) + (sum >> 16);
        }
        pos += n as u64;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    Some((sum as u32).wrapping_add(len as u32))
}

fn format_guid(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32le(b, 0),
        u16le(b, 4),
        u16le(b, 6),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

fn parse_rich(src: &Source, pe_off: u64) -> Option<RichInfo> {
    if !(0x80..=(1 << 20)).contains(&pe_off) {
        return None;
    }
    let stub = src.read(0, pe_off).ok()?;
    if stub.len() < pe_off as usize {
        return None;
    }
    let rich_pos = stub.windows(4).rposition(|w| w == b"Rich")?;
    if rich_pos + 8 > stub.len() {
        return None;
    }
    let key = u32le(&stub, rich_pos + 4);
    let dans = u32::from_le_bytes(*b"DanS") ^ key;
    let mut dpos = None;
    let mut i = 0usize;
    while i + 4 <= rich_pos {
        if u32le(&stub, i) == dans {
            dpos = Some(i);
        }
        i += 4;
    }
    let mut o = dpos? + 16;
    let mut entries = Vec::new();
    while o + 8 <= rich_pos && entries.len() < 256 {
        let id = u32le(&stub, o) ^ key;
        if id == u32::from_le_bytes(*b"Rich") {
            break;
        }
        let count = u32le(&stub, o + 4) ^ key;
        entries.push(((id >> 16) as u16, (id & 0xffff) as u16, count));
        o += 8;
    }
    if entries.is_empty() {
        return None;
    }
    Some(RichInfo {
        key,
        entries,
        checksum_ok: rich_checksum(&stub, pe_off as usize) == key,
    })
}

fn rich_checksum(stub: &[u8], pe_off: usize) -> u32 {
    let mut sum = 0u32;
    for (i, &b) in stub.iter().enumerate().take(pe_off) {
        if (0x3c..0x40).contains(&i) {
            continue;
        }
        sum = sum.wrapping_add(b as u32);
        sum = sum.rotate_left(1);
    }
    sum
}

fn scan_version_resources(data: &[u8]) -> Vec<(String, String)> {
    let keys = [
        "CompanyName",
        "FileDescription",
        "FileVersion",
        "InternalName",
        "LegalCopyright",
        "OriginalFilename",
        "ProductName",
        "ProductVersion",
    ];
    let mut out = Vec::new();
    for key in keys {
        let utf16: Vec<u8> = key.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let mut search_from = 0usize;
        while let Some(i) = find_sub(&data[search_from..], &utf16) {
            let pos = search_from + i + utf16.len();
            if let Some(value) = read_utf16_after(data, pos) {
                let cleaned = value.trim().to_string();
                if !cleaned.is_empty()
                    && cleaned.len() < 256
                    && !out.iter().any(|(k, _): &(String, String)| k == key)
                {
                    out.push((key.to_string(), cleaned));
                }
            }
            search_from = pos;
            if search_from >= data.len() || out.len() >= keys.len() {
                break;
            }
        }
    }
    out
}

fn read_utf16_after(data: &[u8], mut pos: usize) -> Option<String> {
    while pos + 1 < data.len() {
        let unit = u16::from_le_bytes([data[pos], data[pos + 1]]);
        if unit == 0 {
            pos += 2;
            continue;
        }
        if unit >= 0x20 && (unit < 0x7f || unit > 0xa0) && unit != 0xffff {
            break;
        }
        pos += 2;
    }
    let mut units = Vec::new();
    while pos + 1 < data.len() && units.len() < 512 {
        let unit = u16::from_le_bytes([data[pos], data[pos + 1]]);
        if unit == 0 {
            break;
        }
        if unit == 0xffff {
            break;
        }
        units.push(unit);
        pos += 2;
    }
    if units.is_empty() {
        return None;
    }
    let s = String::from_utf16_lossy(&units);
    let printable = s.chars().filter(|c| !c.is_control()).count();
    if printable * 100 / s.chars().count().max(1) >= 90 {
        Some(s)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn naive_checksum(data: &[u8], cs_off: usize) -> u32 {
        let mut buf = data.to_vec();
        for b in buf.iter_mut().skip(cs_off).take(4) {
            *b = 0;
        }
        let mut sum: u64 = 0;
        let mut i = 0usize;
        while i + 1 < buf.len() {
            sum += u16::from_le_bytes([buf[i], buf[i + 1]]) as u64;
            sum = (sum & 0xffff) + (sum >> 16);
            i += 2;
        }
        if i < buf.len() {
            sum += buf[i] as u64;
        }
        sum = (sum & 0xffff) + (sum >> 16);
        sum = (sum & 0xffff) + (sum >> 16);
        (sum as u32).wrapping_add(buf.len() as u32)
    }

    #[test]
    fn checksum_matches_naive_reference() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 % 251) as u8).collect();
        let src = Source::from_mem(data.clone());
        for cs_off in [0usize, 3, 500] {
            assert_eq!(
                compute_pe_checksum(&src, cs_off as u64),
                Some(naive_checksum(&data, cs_off))
            );
        }
    }

    #[test]
    fn checksum_across_chunk_boundary() {
        let len = (1 << 20) + 7;
        let data: Vec<u8> = (0..len).map(|i| (i % 253) as u8).collect();
        let src = Source::from_mem(data.clone());
        assert_eq!(
            compute_pe_checksum(&src, 4096),
            Some(naive_checksum(&data, 4096))
        );
    }

    #[test]
    fn checksum_ignores_stored_field_bytes() {
        let mut a = vec![0x55u8; 4096];
        let mut b = a.clone();
        a[1000..1004].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        b[1000..1004].copy_from_slice(&[1, 2, 3, 4]);
        let sa = Source::from_mem(a);
        let sb = Source::from_mem(b);
        assert_eq!(
            compute_pe_checksum(&sa, 1000),
            compute_pe_checksum(&sb, 1000)
        );
    }
}
