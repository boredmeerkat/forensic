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

use crate::go::{self, GoBuild};
use crate::source::Source;
use crate::util::*;

pub struct Phdr {
    pub p_type: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
}

pub struct Shdr {
    pub name_off: u32,
    pub sh_type: u32,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub entsize: u64,
}

pub struct Hardening {
    pub stack: &'static str,
    pub relro: &'static str,
    pub canary: bool,
    pub fortify: bool,
    pub cet_ibt: bool,
    pub cet_shstk: bool,
    pub bti: bool,
    pub pac: bool,
}

pub struct ElfInfo {
    pub bits: u8,
    pub endian: &'static str,
    pub machine: &'static str,
    pub etype: &'static str,
    pub osabi: String,
    pub abi_version: u8,
    pub entry: u64,
    pub interpreter: Option<String>,
    pub soname: Option<String>,
    pub needed: Vec<String>,
    pub rpath: Option<String>,
    pub runpath: Option<String>,
    pub lib_versions: Vec<(String, Vec<String>)>,
    pub own_versions: Vec<String>,
    pub build_id: Option<String>,
    pub comment: Vec<String>,
    pub producer: Vec<String>,
    pub dynamic: bool,
    pub pie: bool,
    pub stripped: bool,
    pub has_debug: bool,
    pub hardening: Hardening,
    pub go: Option<GoBuild>,
    pub libc: Option<String>,
    pub min_versions: Vec<(String, String)>,
    pub symbols: Vec<String>,
    pub tls: bool,
    pub textrel: bool,
    pub upx: bool,
    pub section_count: usize,
    pub segment_count: usize,
    pub interp_abi: Option<String>,
    pub package_note: Option<String>,
    pub debug_link: Option<String>,
}

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_NOTE: u32 = 4;
const PT_TLS: u32 = 7;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const SHT_SYMTAB: u32 = 2;
const SHT_NOBITS: u32 = 8;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;
const DT_SONAME: i64 = 14;
const DT_RPATH: i64 = 15;
const DT_BIND_NOW: i64 = 24;
const DT_RUNPATH: i64 = 29;
const DT_FLAGS: i64 = 30;
const DT_VERNEED: i64 = 0x6fff_fffe;
const DT_VERNEEDNUM: i64 = 0x6fff_ffff;
const DT_VERDEF: i64 = 0x6fff_fffc;
const DT_VERDEFNUM: i64 = 0x6fff_fffd;
const DT_FLAGS_1: i64 = 0x6fff_fffb;

const MAX_VERSION_RECORDS: usize = 16 * 1024;

const DF_BIND_NOW: u64 = 0x8;
const DF_TEXTREL: u64 = 0x4;
const DF_1_NOW: u64 = 0x1;
const DF_1_PIE: u64 = 0x0800_0000;

pub fn parse(src: &Source) -> Result<ElfInfo, String> {
    let head = src.read(0, 64).map_err(|e| e.to_string())?;
    if head.len() < 52 || !head.starts_with(b"\x7fELF") {
        return Err("not an ELF file".into());
    }
    let class = head[4];
    let be = head[5] == 2;
    let bits: u8 = match class {
        1 => 32,
        2 => 64,
        _ => return Err(format!("unknown ELF class {class}")),
    };
    let r16 = |b: &[u8], o: usize| if be { u16be(b, o) } else { u16le(b, o) };
    let r32 = |b: &[u8], o: usize| if be { u32be(b, o) } else { u32le(b, o) };
    let r64 = |b: &[u8], o: usize| if be { u64be(b, o) } else { u64le(b, o) };

    let e_type = r16(&head, 16);
    let e_machine = r16(&head, 18);
    let (
        e_entry,
        e_phoff,
        e_shoff,
        e_flags,
        e_phentsize,
        mut e_phnum,
        e_shentsize,
        mut e_shnum,
        mut e_shstrndx,
    );
    if bits == 64 {
        e_entry = r64(&head, 24);
        e_phoff = r64(&head, 32);
        e_shoff = r64(&head, 40);
        e_flags = r32(&head, 48);
        e_phentsize = r16(&head, 54) as u64;
        e_phnum = r16(&head, 56) as usize;
        e_shentsize = r16(&head, 58) as u64;
        e_shnum = r16(&head, 60) as usize;
        e_shstrndx = r16(&head, 62) as usize;
    } else {
        e_entry = r32(&head, 24) as u64;
        e_phoff = r32(&head, 28) as u64;
        e_shoff = r32(&head, 32) as u64;
        e_flags = r32(&head, 36);
        e_phentsize = r16(&head, 42) as u64;
        e_phnum = r16(&head, 44) as usize;
        e_shentsize = r16(&head, 46) as u64;
        e_shnum = r16(&head, 48) as usize;
        e_shstrndx = r16(&head, 50) as usize;
    }
    let _ = e_flags;

    if e_shoff > 0 && (e_shnum == 0 || e_phnum == 0xffff || e_shstrndx == 0xffff) {
        let sh0 = if bits == 64 { 64 } else { 40 };
        if let Ok(b0) = src.read(e_shoff, sh0 as u64) {
            if b0.len() >= sh0 {
                if e_shnum == 0 {
                    e_shnum = if bits == 64 {
                        r64(&b0, 32)
                    } else {
                        r32(&b0, 20) as u64
                    } as usize;
                }
                if e_phnum == 0xffff {
                    e_phnum = r32(&b0, if bits == 64 { 44 } else { 28 }) as usize;
                }
                if e_shstrndx == 0xffff {
                    e_shstrndx = r32(&b0, if bits == 64 { 40 } else { 24 }) as usize;
                }
            }
        }
    }

    if e_phnum > 65536 || e_shnum > 65536 {
        return Err("implausible ELF header counts".into());
    }

    let mut phdrs = Vec::with_capacity(e_phnum);
    let phdr_min = if bits == 64 { 56 } else { 32 };
    if e_phoff > 0 && e_phentsize as usize >= phdr_min {
        for i in 0..e_phnum {
            let off = match (i as u64)
                .checked_mul(e_phentsize)
                .and_then(|delta| e_phoff.checked_add(delta))
            {
                Some(off) => off,
                None => return Err("ELF program header offset overflow".into()),
            };
            let b = src.read(off, phdr_min as u64).map_err(|e| e.to_string())?;
            if b.len() < phdr_min {
                break;
            }
            let p = if bits == 64 {
                Phdr {
                    p_type: r32(&b, 0),
                    flags: r32(&b, 4),
                    offset: r64(&b, 8),
                    vaddr: r64(&b, 16),
                    filesz: r64(&b, 32),
                }
            } else {
                Phdr {
                    p_type: r32(&b, 0),
                    offset: r32(&b, 4) as u64,
                    vaddr: r32(&b, 8) as u64,
                    filesz: r32(&b, 16) as u64,
                    flags: r32(&b, 24),
                }
            };
            phdrs.push(p);
        }
    }

    let mut shdrs = Vec::with_capacity(e_shnum);
    let shdr_min = if bits == 64 { 64 } else { 40 };
    if e_shoff > 0 && e_shentsize as usize >= shdr_min {
        for i in 0..e_shnum {
            let off = match (i as u64)
                .checked_mul(e_shentsize)
                .and_then(|delta| e_shoff.checked_add(delta))
            {
                Some(off) => off,
                None => return Err("ELF section header offset overflow".into()),
            };
            let b = src.read(off, shdr_min as u64).map_err(|e| e.to_string())?;
            if b.len() < shdr_min {
                break;
            }
            let s = if bits == 64 {
                Shdr {
                    name_off: r32(&b, 0),
                    sh_type: r32(&b, 4),
                    offset: r64(&b, 24),
                    size: r64(&b, 32),
                    link: r32(&b, 40),
                    entsize: r64(&b, 56),
                }
            } else {
                Shdr {
                    name_off: r32(&b, 0),
                    sh_type: r32(&b, 4),
                    offset: r32(&b, 16) as u64,
                    size: r32(&b, 20) as u64,
                    link: r32(&b, 24),
                    entsize: r32(&b, 36) as u64,
                }
            };
            shdrs.push(s);
        }
    }

    let mut section_names: Vec<String> = Vec::with_capacity(shdrs.len());
    if e_shstrndx < shdrs.len() {
        let sh = &shdrs[e_shstrndx];
        if sh.sh_type != SHT_NOBITS {
            let data = src
                .read(sh.offset, sh.size.min(8 << 20))
                .map_err(|e| e.to_string())?;
            for s in &shdrs {
                section_names.push(cstr_at(&data, s.name_off as usize));
            }
        }
    }
    while section_names.len() < shdrs.len() {
        section_names.push(String::new());
    }

    let section = |name: &str| -> Option<&Shdr> {
        shdrs
            .iter()
            .enumerate()
            .find(|(i, _)| section_names[*i] == name)
            .map(|(_, s)| s)
    };

    let load_segments: Vec<&Phdr> = phdrs.iter().filter(|p| p.p_type == PT_LOAD).collect();
    let map_va = move |va: u64| -> Option<u64> {
        for p in &load_segments {
            if va >= p.vaddr && va < p.vaddr.saturating_add(p.filesz.max(1)) {
                return p.offset.checked_add(va - p.vaddr);
            }
        }
        None
    };

    let interpreter = phdrs
        .iter()
        .find(|p| p.p_type == PT_INTERP)
        .and_then(|p| src.read(p.offset, p.filesz.min(4096)).ok())
        .map(|b| cstr(&b))
        .filter(|s| !s.is_empty());

    let dynamic = phdrs.iter().any(|p| p.p_type == PT_DYNAMIC) || section(".dynamic").is_some();

    let mut tags: Vec<(i64, u64)> = Vec::new();
    {
        let dyn_data = if let Some(sh) = section(".dynamic") {
            src.read(sh.offset, sh.size.min(4 << 20))
                .unwrap_or_default()
        } else if let Some(p) = phdrs.iter().find(|p| p.p_type == PT_DYNAMIC) {
            src.read(p.offset, p.filesz.min(4 << 20))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let e = if bits == 64 { 16 } else { 8 };
        let mut o = 0usize;
        while o + e <= dyn_data.len() && tags.len() < 100_000 {
            let tag = if bits == 64 {
                r64(&dyn_data, o) as i64
            } else {
                r32(&dyn_data, o) as i32 as i64
            };
            let val = if bits == 64 {
                r64(&dyn_data, o + 8)
            } else {
                r32(&dyn_data, o + 4) as u64
            };
            if tag == DT_NULL && val == 0 {
                tags.push((tag, val));
                break;
            }
            tags.push((tag, val));
            o += e;
        }
    }

    let mut dynstr: Vec<u8> = Vec::new();
    let strtab_va = tags.iter().find(|(t, _)| *t == DT_STRTAB).map(|(_, v)| *v);
    let strsz = tags.iter().find(|(t, _)| *t == DT_STRSZ).map(|(_, v)| *v);
    if let (Some(va), Some(sz)) = (strtab_va, strsz) {
        if let Some(off) = map_va(va) {
            dynstr = src.read(off, sz.min(64 << 20)).unwrap_or_default();
        }
    }
    if dynstr.is_empty() {
        if let Some(sh) = section(".dynstr") {
            dynstr = src
                .read(sh.offset, sh.size.min(64 << 20))
                .unwrap_or_default();
        }
    }

    let dynstr_of = |tags: &[(i64, u64)], tag: i64| -> Option<String> {
        let off = tags.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v)?;
        let s = cstr_at(&dynstr, off as usize);
        if s.is_empty() { None } else { Some(s) }
    };
    let needed: Vec<String> = tags
        .iter()
        .filter(|(t, _)| *t == DT_NEEDED)
        .map(|(_, v)| cstr_at(&dynstr, *v as usize))
        .filter(|s| !s.is_empty() && s.len() < 512)
        .collect();
    let soname = dynstr_of(&tags, DT_SONAME);
    let rpath = dynstr_of(&tags, DT_RPATH);
    let runpath = dynstr_of(&tags, DT_RUNPATH);

    let mut bind_now = tags.iter().any(|(t, _)| *t == DT_BIND_NOW);
    let mut textrel = false;
    let mut flags1_pie = false;
    for (t, v) in &tags {
        if *t == DT_FLAGS {
            if v & DF_BIND_NOW != 0 {
                bind_now = true;
            }
            if v & DF_TEXTREL != 0 {
                textrel = true;
            }
        }
        if *t == DT_FLAGS_1 {
            if v & DF_1_NOW != 0 {
                bind_now = true;
            }
            if v & DF_1_PIE != 0 {
                flags1_pie = true;
            }
        }
    }

    let mut lib_versions: Vec<(String, Vec<String>)> = Vec::new();
    let mut version_budget = MAX_VERSION_RECORDS;
    if let Some(va) = tags.iter().find(|(t, _)| *t == DT_VERNEED).map(|(_, v)| *v) {
        let count = tags
            .iter()
            .find(|(t, _)| *t == DT_VERNEEDNUM)
            .map(|(_, v)| *v as usize)
            .unwrap_or(0)
            .min(4096);
        if let Some(base) = map_va(va) {
            let mut cur = base;
            for _ in 0..count {
                if version_budget == 0 {
                    break;
                }
                version_budget -= 1;
                let vn = match src.read(cur, 16) {
                    Ok(b) if b.len() == 16 => b,
                    _ => break,
                };
                let cnt = r16(&vn, 2) as usize;
                let file = r32(&vn, 4) as usize;
                let aux = r32(&vn, 8) as usize;
                let next = r32(&vn, 12) as usize;
                let lib = cstr_at(&dynstr, file);
                let mut vers = Vec::new();
                let Some(mut aux_off) = cur.checked_add(aux as u64) else {
                    break;
                };
                for _ in 0..cnt.min(4096) {
                    if version_budget == 0 {
                        break;
                    }
                    version_budget -= 1;
                    let va_b = match src.read(aux_off, 16) {
                        Ok(b) if b.len() == 16 => b,
                        _ => break,
                    };
                    let name = r32(&va_b, 8) as usize;
                    let vnext = r32(&va_b, 12) as usize;
                    let vname = cstr_at(&dynstr, name);
                    if !vname.is_empty() {
                        vers.push(vname);
                    }
                    if vnext == 0 {
                        break;
                    }
                    let Some(next_aux) = aux_off.checked_add(vnext as u64) else {
                        break;
                    };
                    aux_off = next_aux;
                }
                if !lib.is_empty() {
                    vers.sort();
                    vers.dedup();
                    lib_versions.push((lib, vers));
                }
                if next == 0 {
                    break;
                }
                let Some(next_cur) = cur.checked_add(next as u64) else {
                    break;
                };
                cur = next_cur;
            }
        }
    }

    let mut own_versions: Vec<String> = Vec::new();
    if let Some(va) = tags.iter().find(|(t, _)| *t == DT_VERDEF).map(|(_, v)| *v) {
        let count = tags
            .iter()
            .find(|(t, _)| *t == DT_VERDEFNUM)
            .map(|(_, v)| *v as usize)
            .unwrap_or(0)
            .min(4096);
        if let Some(base) = map_va(va) {
            let mut cur = base;
            for _ in 0..count {
                if version_budget == 0 {
                    break;
                }
                version_budget -= 1;
                let vd = match src.read(cur, 20) {
                    Ok(b) if b.len() == 20 => b,
                    _ => break,
                };
                let cnt = r16(&vd, 6) as usize;
                let aux = r32(&vd, 12) as usize;
                let next = r32(&vd, 16) as usize;
                let Some(mut aux_off) = cur.checked_add(aux as u64) else {
                    break;
                };
                for _ in 0..cnt.min(64) {
                    if version_budget == 0 {
                        break;
                    }
                    version_budget -= 1;
                    let a = match src.read(aux_off, 8) {
                        Ok(b) if b.len() == 8 => b,
                        _ => break,
                    };
                    let name = r32(&a, 0) as usize;
                    let vnext = r32(&a, 4) as usize;
                    let vname = cstr_at(&dynstr, name);
                    if !vname.is_empty() {
                        own_versions.push(vname);
                    }
                    if vnext == 0 {
                        break;
                    }
                    let Some(next_aux) = aux_off.checked_add(vnext as u64) else {
                        break;
                    };
                    aux_off = next_aux;
                }
                if next == 0 {
                    break;
                }
                let Some(next_cur) = cur.checked_add(next as u64) else {
                    break;
                };
                cur = next_cur;
            }
        }
    }
    own_versions.sort();
    own_versions.dedup();

    let mut sym_names: Vec<String> = Vec::new();
    if let Some(sh) = section(".dynsym") {
        let strtab = shdrs.get(sh.link as usize).map(|s| (s.offset, s.size));
        if let Some((soff, ssize)) = strtab {
            let strs = src.read(soff, ssize.min(64 << 20)).unwrap_or_default();
            let ent = if sh.entsize > 0 {
                sh.entsize as usize
            } else if bits == 64 {
                24
            } else {
                16
            };
            let count = (sh.size / ent.max(1) as u64).min(500_000) as usize;
            let data = src
                .read(sh.offset, sh.size.min(64 << 20))
                .unwrap_or_default();
            for i in 0..count {
                let o = i * ent;
                if o + 4 > data.len() {
                    break;
                }
                let name = r32(&data, o) as usize;
                if name != 0 && name < strs.len() {
                    let s = cstr_at(&strs, name);
                    if !s.is_empty() && sym_names.len() < 300_000 {
                        sym_names.push(s);
                    }
                }
            }
        }
    }

    let canary = sym_names
        .iter()
        .any(|s| s == "__stack_chk_fail" || s == "__stack_chk_guard")
        || sym_names.iter().any(|s| s.starts_with("__stack_chk"));
    let fortify = sym_names
        .iter()
        .any(|s| s.ends_with("_chk") && s.starts_with('_'));

    let mut build_id = None;
    let mut cet_ibt = false;
    let mut cet_shstk = false;
    let mut bti = false;
    let mut pac = false;
    let mut interp_abi = None;
    let mut package_note = None;
    let note_ranges: Vec<(u64, u64)> = phdrs
        .iter()
        .filter(|p| p.p_type == PT_NOTE)
        .map(|p| (p.offset, p.filesz.min(1 << 20)))
        .chain(
            shdrs
                .iter()
                .enumerate()
                .filter(|(i, s)| section_names[*i].starts_with(".note") && s.sh_type != SHT_NOBITS)
                .map(|(_, s)| (s.offset, s.size.min(1 << 20))),
        )
        .collect();
    for (off, size) in note_ranges {
        let buf = match src.read(off, size) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let mut o = 0usize;
        while o + 12 <= buf.len() {
            let namesz = r32(&buf, o) as usize;
            let descsz = r32(&buf, o + 4) as usize;
            let ntype = r32(&buf, o + 8) as usize;
            let name_start = o + 12;
            let name_end = name_start.saturating_add(namesz);
            let desc_start = name_start
                .saturating_add(namesz.saturating_add(3) & !3)
                .min(buf.len());
            let desc_end = desc_start.saturating_add(descsz).min(buf.len());
            if name_end > buf.len() {
                break;
            }
            let name = String::from_utf8_lossy(
                &buf[name_start..name_start + namesz.min(buf.len() - name_start)],
            );
            let name = name.trim_end_matches('\0');
            if name == "GNU" && ntype == 3 && desc_end > desc_start && descsz > 0 {
                build_id = Some(hex(&buf[desc_start..desc_end]));
            }
            if name == "GNU" && ntype == 5 {
                let desc = &buf[desc_start..desc_end];
                let mut p = 0usize;
                while p.saturating_add(8) <= desc.len() {
                    let ptype = r32(desc, p);
                    let psize = r32(desc, p + 4) as usize;
                    let phead = p.saturating_add(8);
                    let pdata =
                        &desc[phead.min(desc.len())..phead.saturating_add(psize).min(desc.len())];
                    if ptype == 0xc000_0002 && pdata.len() >= 4 {
                        let v = r32(pdata, 0);
                        cet_ibt = v & 1 != 0;
                        cet_shstk = v & 2 != 0;
                    }
                    if ptype == 0xc000_0000 && pdata.len() >= 4 {
                        let v = r32(pdata, 0);
                        bti = v & 1 != 0;
                        pac = v & 2 != 0;
                    }
                    let step = 8usize.saturating_add(psize.saturating_add(7) & !7);
                    let Some(next_p) = p.checked_add(step) else {
                        break;
                    };
                    p = next_p;
                }
            }
            if name == "FDO" && ntype == 0xcafe && desc_end > desc_start {
                let s = String::from_utf8_lossy(&buf[desc_start..desc_end])
                    .trim_end_matches('\0')
                    .trim()
                    .to_string();
                if !s.is_empty() && s.len() < 8192 {
                    package_note = Some(s);
                }
            }
            if name == "GNU" && ntype == 1 && descsz >= 16 {
                let d = &buf[desc_start..desc_end];
                let os = r32(d, 0);
                let major = r32(d, 4);
                let minor = r32(d, 8);
                let patch = r32(d, 12);
                interp_abi = Some(if os == 0 {
                    format!("Linux {major}.{minor}.{patch}")
                } else {
                    format!("os {os} {major}.{minor}.{patch}")
                });
            }
            o = desc_start.saturating_add(descsz.saturating_add(3) & !3);
            if o <= name_start {
                break;
            }
        }
    }

    let stack = match phdrs.iter().find(|p| p.p_type == PT_GNU_STACK) {
        Some(p) if p.flags & 1 == 0 => "non-executable",
        Some(_) => "executable",
        None => "unknown",
    };
    let relro = if phdrs.iter().any(|p| p.p_type == PT_GNU_RELRO) {
        if bind_now { "full" } else { "partial" }
    } else {
        "none"
    };

    let debug_link = section(".gnu_debuglink")
        .and_then(|s| src.read(s.offset, s.size.min(4096)).ok())
        .map(|b| cstr(&b))
        .filter(|s| !s.is_empty());

    let comment = section(".comment")
        .and_then(|s| src.read(s.offset, s.size.min(1 << 20)).ok())
        .map(|b| {
            b.split(|&c| c == 0)
                .map(|s| String::from_utf8_lossy(s).trim().to_string())
                .filter(|s| !s.is_empty() && s.len() < 256)
                .collect()
        })
        .unwrap_or_default();

    let mut producer = Vec::new();
    for sec in [".debug_str", ".debug_line_str"] {
        if let Some(s) = section(sec) {
            if let Ok(b) = src.read(s.offset, s.size.min(16 << 20)) {
                for marker in [
                    "rustc version ",
                    "clang version ",
                    "GNU C17 ",
                    "GNU C11 ",
                    "GNU C++17 ",
                    "GNU C++14 ",
                    "GNU C++11 ",
                    "GNU C ",
                ] {
                    let mut pos = 0usize;
                    while let Some(i) = find_sub(&b[pos..], marker.as_bytes()) {
                        let start = pos + i + marker.len();
                        if let Some(v) = parse_version_token(&b[start..]) {
                            let entry = format!("{marker}{v}");
                            if !producer.contains(&entry) {
                                producer.push(entry);
                            }
                        }
                        pos = start;
                        if producer.len() > 32 {
                            break;
                        }
                    }
                }
            }
        }
    }

    let stripped = !shdrs
        .iter()
        .enumerate()
        .any(|(i, s)| s.sh_type == SHT_SYMTAB && section_names[i] == ".symtab" && s.size > 0);
    let has_debug = shdrs
        .iter()
        .enumerate()
        .any(|(i, s)| section_names[i].starts_with(".debug_") && s.size > 0);
    let tls = phdrs.iter().any(|p| p.p_type == PT_TLS);

    let etype = match e_type {
        1 => "relocatable object",
        2 => "executable",
        3 => "shared object",
        4 => "core dump",
        _ => "unknown",
    };
    let pie = e_type == 3 && (interpreter.is_some() || flags1_pie);

    let mut libc = None;
    if let Some(i) = &interpreter {
        if i.contains("musl") {
            libc = Some("musl".into());
        } else if i.contains("ld-linux") || i.contains("ld.so") {
            libc = Some("glibc".into());
        } else if i.contains("uclibc") {
            libc = Some("uclibc".into());
        }
    }
    if libc.is_none() {
        if needed.iter().any(|n| n.contains("musl")) {
            libc = Some("musl".into());
        } else if lib_versions
            .iter()
            .any(|(_, v)| v.iter().any(|s| s.starts_with("GLIBC_")))
        {
            libc = Some("glibc".into());
        }
    }

    let mut min_versions: Vec<(String, String)> = Vec::new();
    let max_ver = |prefix: &str| -> Option<String> {
        if prefix == "GLIBC_" && libc.as_deref() == Some("musl") {
            return None;
        }
        let mut best: Option<(Vec<u64>, String)> = None;
        for (_, vers) in &lib_versions {
            for v in vers {
                if let Some(rest) = v.strip_prefix(prefix) {
                    let nums: Vec<u64> = rest
                        .split('.')
                        .map_while(|p| p.parse::<u64>().ok())
                        .collect();
                    if nums.is_empty() {
                        continue;
                    }
                    if best.as_ref().map(|(b, _)| nums > *b).unwrap_or(true) {
                        best = Some((nums, rest.to_string()));
                    }
                }
            }
        }
        best.map(|(_, s)| s)
    };
    if let Some(v) = max_ver("GLIBC_") {
        min_versions.push(("glibc".into(), format!(">= {v}")));
    }
    if let Some(v) = max_ver("GLIBCXX_") {
        min_versions.push(("libstdc++".into(), format!(">= {v}")));
    }
    if let Some(v) = max_ver("CXXABI_") {
        min_versions.push(("libstdc++ (CXXABI)".into(), format!(">= {v}")));
    }
    if let Some(v) = max_ver("GCC_") {
        min_versions.push(("libgcc".into(), format!(">= {v}")));
    }
    if let Some(v) = max_ver("GLIBCXX_LDBL_") {
        min_versions.push(("libstdc++ (ldbl)".into(), format!(">= {v}")));
    }

    let upx = find_sub(&head, b"UPX!").is_some()
        || section_names
            .iter()
            .any(|n| n.starts_with(".UPX") || n == ".upx");

    let mut go_ranges: Vec<(u64, u64)> = Vec::new();
    for name in [".go.buildinfo", ".rodata", ".data"] {
        if let Some(s) = section(name) {
            if s.sh_type != SHT_NOBITS && s.size > 0 {
                go_ranges.push((s.offset, s.offset.saturating_add(s.size)));
            }
        }
    }
    if src.len() <= 512 << 20 && go::looks_go(src) {
        go_ranges.push((0, src.len()));
    }
    let go = if !go_ranges.is_empty() {
        go::find_and_parse_multi(src, &go_ranges, &map_va)
    } else {
        None
    };

    let _ = e_entry;
    let _ = e_shoff;
    let _ = e_shentsize;
    Ok(ElfInfo {
        bits,
        endian: if be { "big" } else { "little" },
        machine: machine_name(e_machine),
        etype,
        osabi: osabi_name(head[7] as u32).to_string(),
        abi_version: head[8],
        entry: e_entry,
        interpreter,
        soname,
        needed,
        rpath,
        runpath,
        lib_versions,
        own_versions,
        build_id,
        comment,
        producer,
        dynamic,
        pie,
        stripped,
        has_debug,
        hardening: Hardening {
            stack,
            relro,
            canary,
            fortify,
            cet_ibt,
            cet_shstk,
            bti,
            pac,
        },
        go,
        libc,
        min_versions,
        symbols: sym_names,
        tls,
        textrel,
        upx,
        section_count: shdrs.len(),
        segment_count: phdrs.len(),
        interp_abi,
        package_note,
        debug_link,
    })
}

pub fn machine_name(m: u16) -> &'static str {
    match m {
        0 => "none",
        2 => "sparc",
        3 => "i386",
        4 => "m68k",
        8 => "mips",
        20 => "ppc",
        21 => "ppc64",
        22 => "s390",
        40 => "arm",
        42 => "superh",
        43 => "sparcv9",
        50 => "ia64",
        62 => "x86-64",
        76 => "cris",
        88 => "m32r",
        92 => "openrisc",
        94 => "xtensa",
        106 => "blackfin",
        113 => "altera-nios2",
        183 => "aarch64",
        189 => "microblaze",
        243 => "riscv",
        247 => "bpf",
        258 => "loongarch",
        0x101 => "arc",
        0x9026 => "alpha",
        _ => "unknown",
    }
}

pub fn osabi_name(v: u32) -> &'static str {
    match v {
        0 => "System V",
        1 => "HP-UX",
        2 => "NetBSD",
        3 => "GNU/Linux",
        6 => "Solaris",
        7 => "AIX",
        9 => "FreeBSD",
        12 => "OpenBSD",
        64 => "ARM EABI",
        97 => "ARM",
        255 => "Standalone",
        _ => "unknown",
    }
}
