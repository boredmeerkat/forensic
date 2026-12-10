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

use crate::archive::ArchiveReport;
use crate::elf::ElfInfo;
use crate::go::GoBuild;
use crate::hash::Algo;
use crate::json::J;
use crate::lang::Lang;
use crate::macho::MachOInfo;
use crate::magic::Magic;
use crate::pe::PeInfo;
use crate::util::*;
use crate::zip::ZipInfo;

pub const TOOL: &str = concat!("forensic ", env!("CARGO_PKG_VERSION"));

pub enum FormatData {
    None,
    Info(&'static str, Vec<(String, String)>),
    Elf(ElfInfo),
    Pe(PeInfo),
    MachO(MachOInfo),
    Zip(ZipInfo),
    Archive(ArchiveReport),
}

pub struct Analysis {
    pub path: String,
    pub symlink_target: Option<String>,
    pub kind: String,
    pub size: u64,
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub inode: Option<u64>,
    pub nlink: Option<u64>,
    pub mtime: Option<(i64, u32)>,
    pub ctime: Option<(i64, u32)>,
    pub atime: Option<(i64, u32)>,
    pub magic: Magic,
    pub entropy: Option<f64>,
    pub hashes: Vec<(Algo, String)>,
    pub format: FormatData,
    pub languages: Vec<Lang>,
    pub toolchain: Vec<String>,
    pub banners: Vec<(String, String)>,
    pub notes: Vec<String>,
}

const W: usize = 15;
const DEFAULT_LIST_LIMIT: usize = 40;

fn kv(out: &mut String, k: &str, v: impl AsRef<str>) {
    out.push_str(&format!("  {:<w$} {}\n", k, v.as_ref(), w = W));
}

fn section(out: &mut String, title: &str) {
    out.push('\n');
    out.push_str(title);
    out.push('\n');
}

fn go_of(a: &Analysis) -> Option<&GoBuild> {
    match &a.format {
        FormatData::Elf(e) => e.go.as_ref(),
        FormatData::Pe(p) => p.go.as_ref(),
        FormatData::MachO(m) => m.go.as_ref(),
        _ => None,
    }
}

#[allow(dead_code)]
pub fn human(a: &Analysis) -> String {
    human_with(a, false)
}

pub fn human_with(a: &Analysis, list_all: bool) -> String {
    let mut out = String::new();
    kv(&mut out, "path", clean(&a.path));
    if let Some(t) = &a.symlink_target {
        kv(&mut out, "symlink", format!("-> {}", clean(t)));
    }
    kv(&mut out, "kind", &a.kind);
    kv(&mut out, "size", format!("{} bytes", format_size(a.size)));
    if let Some(mode) = a.mode {
        kv(
            &mut out,
            "mode",
            format!("{} ({:04o})", mode_string(mode, &a.kind), mode & 0o7777),
        );
    }
    if let (Some(uid), Some(gid)) = (a.uid, a.gid) {
        kv(&mut out, "owner", format!("{uid}:{gid}"));
    }
    if let Some(inode) = a.inode {
        let mut s = inode.to_string();
        if let Some(n) = a.nlink {
            s.push_str(&format!(" ({n} links)"));
        }
        kv(&mut out, "inode", s);
    }
    if let Some((s, n)) = a.mtime {
        kv(&mut out, "modified", format_timestamp(s, n));
    }
    if let Some((s, n)) = a.ctime {
        kv(&mut out, "changed", format_timestamp(s, n));
    }
    if let Some((s, n)) = a.atime {
        kv(&mut out, "accessed", format_timestamp(s, n));
    }
    if let Some(e) = a.entropy {
        kv(&mut out, "entropy", format!("{e:.4} bits/byte"));
    }
    kv(&mut out, "magic", &a.magic.description);
    kv(&mut out, "mime", &a.magic.mime);

    if !a.hashes.is_empty() {
        section(&mut out, "checksums");
        for (algo, hash) in &a.hashes {
            kv(&mut out, algo.name(), hash);
        }
    }

    match &a.format {
        FormatData::Elf(e) => elf_section(&mut out, e),
        FormatData::Pe(p) => pe_section(&mut out, p),
        FormatData::MachO(m) => macho_section(&mut out, m),
        FormatData::Zip(z) => zip_section(&mut out, z, list_all),
        FormatData::Archive(a) => archive_section(&mut out, a, list_all),
        FormatData::Info(title, fields) => {
            section(&mut out, title);
            for (k, v) in fields {
                kv(&mut out, k, clean(v));
            }
        }
        FormatData::None => {}
    }

    if let Some(go) = go_of(a) {
        section(&mut out, "go build info");
        kv(&mut out, "version", &go.version);
        if let Some(p) = &go.path {
            kv(&mut out, "main package", clean(p));
        }
        if let Some((mp, mv)) = &go.main {
            kv(&mut out, "main module", format!("{} {}", clean(mp), mv));
        }
        if !go.deps.is_empty() {
            kv(
                &mut out,
                "modules",
                format!("{} dependencies", go.deps.len()),
            );
            for (p, v) in go.deps.iter().take(200) {
                out.push_str(&format!("    {} {}\n", clean(p), v));
            }
            if go.deps.len() > 200 {
                out.push_str(&format!("    ... {} more\n", go.deps.len() - 200));
            }
        }
        if !go.settings.is_empty() {
            let s: Vec<String> = go
                .settings
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            kv(&mut out, "settings", s.join(" "));
        }
    }

    if !a.toolchain.is_empty() {
        section(&mut out, "toolchain");
        for t in &a.toolchain {
            out.push_str(&format!("  {}\n", clean(t)));
        }
    }

    if !a.languages.is_empty() {
        section(&mut out, "language");
        for lang in &a.languages {
            let v = lang
                .version
                .as_ref()
                .map(|v| format!(" {v}"))
                .unwrap_or_default();
            out.push_str(&format!(
                "  {}{} ({})\n",
                clean(&lang.name),
                clean(&v),
                lang.confidence
            ));
            for ev in lang.evidence.iter().take(6) {
                out.push_str(&format!("      {}\n", clean(ev)));
            }
        }
    }

    if !a.banners.is_empty() {
        section(&mut out, "embedded library versions");
        for (label, version) in &a.banners {
            kv(&mut out, label, version);
        }
    }

    if !a.notes.is_empty() {
        section(&mut out, "notes");
        for n in &a.notes {
            out.push_str(&format!("  - {}\n", clean(n)));
        }
    }

    out
}

fn elf_section(out: &mut String, e: &ElfInfo) {
    section(out, "format");
    kv(out, "class", format!("{}-bit {}", e.bits, e.endian));
    let kind = if e.pie {
        format!("{} (PIE)", e.etype)
    } else {
        e.etype.to_string()
    };
    kv(out, "type", kind);
    kv(out, "machine", e.machine);
    let osabi = if e.abi_version > 0 {
        format!("{} (ABI version {})", e.osabi, e.abi_version)
    } else {
        e.osabi.to_string()
    };
    kv(out, "osabi", osabi);
    if let Some(abi) = &e.interp_abi {
        kv(out, "kernel abi", abi);
    }
    kv(
        out,
        "entry",
        format!("0x{:0w$x}", e.entry, w = (e.bits / 4) as usize),
    );
    kv(
        out,
        "segments",
        format!("{} segments, {} sections", e.segment_count, e.section_count),
    );
    if let Some(bid) = &e.build_id {
        kv(out, "build id", bid);
    }
    if let Some(p) = &e.package_note {
        kv(out, "package", clean(p));
    }
    if let Some(d) = &e.debug_link {
        kv(out, "debug link", clean(d));
    }
    kv(out, "stripped", if e.stripped { "yes" } else { "no" });
    kv(
        out,
        "debug info",
        if e.has_debug { "present" } else { "none" },
    );
    kv(out, "tls", if e.tls { "yes" } else { "no" });
    if e.upx {
        kv(out, "packer", "UPX");
    }

    section(out, "linkage");
    let linkage = if !e.dynamic {
        "no (static)"
    } else if e.interpreter.is_none() && e.needed.is_empty() {
        if e.pie {
            "no (static, PIE)"
        } else {
            "no (static)"
        }
    } else {
        "yes"
    };
    kv(out, "dynamic", linkage);
    if let Some(i) = &e.interpreter {
        kv(out, "interpreter", clean(i));
    }
    if let Some(l) = &e.libc {
        kv(out, "libc", l);
    }
    if let Some(s) = &e.soname {
        kv(out, "soname", clean(s));
    }
    if let Some(r) = &e.rpath {
        kv(out, "rpath", clean(r));
    }
    if let Some(r) = &e.runpath {
        kv(out, "runpath", clean(r));
    }
    if !e.own_versions.is_empty() {
        kv(out, "symbol versions", e.own_versions.join(", "));
    }
    if !e.needed.is_empty() {
        kv(out, "needed", clean(&e.needed[0]));
        for n in e.needed.iter().skip(1) {
            out.push_str(&format!("  {:<w$} {}\n", "", clean(n), w = W));
        }
    }
    if !e.min_versions.is_empty() {
        let mut first = true;
        for (k, v) in &e.min_versions {
            let value = format!("{k} {v}");
            if first {
                kv(out, "requires", value);
                first = false;
            } else {
                out.push_str(&format!("  {:<w$} {}\n", "", value, w = W));
            }
        }
    }
    if !e.lib_versions.is_empty() {
        kv(
            out,
            "versions",
            format!("{} shared libraries", e.lib_versions.len()),
        );
        for (lib, vers) in &e.lib_versions {
            out.push_str(&format!("    {:<28}{}\n", clean(lib), vers.join(" ")));
        }
    }

    section(out, "hardening");
    kv(out, "stack", e.hardening.stack);
    kv(out, "relro", e.hardening.relro);
    kv(out, "canary", if e.hardening.canary { "yes" } else { "no" });
    kv(
        out,
        "fortify",
        if e.hardening.fortify { "yes" } else { "no" },
    );
    if e.hardening.cet_ibt || e.hardening.cet_shstk {
        kv(
            out,
            "cet",
            format!(
                "{}{}{}",
                if e.hardening.cet_ibt { "IBT" } else { "" },
                if e.hardening.cet_ibt && e.hardening.cet_shstk {
                    "+"
                } else {
                    ""
                },
                if e.hardening.cet_shstk { "SHSTK" } else { "" }
            ),
        );
    }
    if e.hardening.bti || e.hardening.pac {
        kv(
            out,
            "arm64",
            format!(
                "{}{}{}",
                if e.hardening.bti { "BTI" } else { "" },
                if e.hardening.bti && e.hardening.pac {
                    "+"
                } else {
                    ""
                },
                if e.hardening.pac { "PAC" } else { "" }
            ),
        );
    }
    if e.textrel {
        kv(out, "textrel", "yes (writable text relocations)");
    }
}

fn pe_section(out: &mut String, p: &PeInfo) {
    section(out, "format");
    kv(out, "machine", format!("{} ({} bit)", p.machine, p.bits));
    kv(out, "subsystem", p.subsystem);
    kv(
        out,
        "type",
        if p.dll {
            "dynamic library"
        } else {
            "executable"
        },
    );
    if p.timestamp != 0 && p.timestamp != 0xffff_ffff {
        kv(out, "compiled", format_timestamp(p.timestamp as i64, 0));
    } else {
        kv(out, "compiled", "timestamp not set (reproducible build?)");
    }
    kv(out, "entry", format!("0x{:x}", p.entry));
    kv(out, "image base", format!("0x{:x}", p.image_base));
    kv(out, "sections", p.sections.len().to_string());
    if p.coff_symbols > 0 {
        kv(
            out,
            "coff symbols",
            format!(
                "{} (debug symbols present)",
                format_size(p.coff_symbols as u64)
            ),
        );
    }
    if let Some(clr) = &p.clr {
        kv(out, "clr", clr);
    }
    if p.signed {
        kv(out, "signature", "authenticode certificate present");
        if let Some(h) = &p.cert_sha256 {
            kv(out, "cert sha256", h);
        }
    } else {
        kv(out, "signature", "unsigned");
    }
    match p.checksum_ok {
        Some(true) => kv(out, "checksum", "ok"),
        Some(false) => kv(out, "checksum", "MISMATCH"),
        None => {}
    }
    if let Some(n) = p.tls_callbacks {
        kv(
            out,
            "tls callbacks",
            if n == 0 {
                "declared, none registered".to_string()
            } else {
                format!("{n} registered")
            },
        );
    }
    if let Some(pdb) = &p.pdb_path {
        let mut v = clean(pdb);
        if let (Some(g), Some(a)) = (&p.pdb_guid, p.pdb_age) {
            v.push_str(&format!(" (GUID {g}, age {a})"));
        }
        kv(out, "pdb", v);
    }
    if let Some(r) = &p.rich {
        let total: u32 = r.entries.iter().map(|(_, _, c)| *c).sum();
        let max_build = r.entries.iter().map(|(_, b, _)| *b).max().unwrap_or(0);
        let mut v = format!(
            "{} tool entries, {} objects, max build {max_build}",
            r.entries.len(),
            format_size(total as u64)
        );
        if !r.checksum_ok {
            v.push_str(" (checksum mismatch)");
        }
        kv(out, "rich header", v);
    }
    if p.overlay > 0 {
        kv(
            out,
            "overlay",
            format!("{} bytes after last section", format_size(p.overlay)),
        );
    }

    let h = &p.load_config;
    section(out, "hardening");
    kv(out, "aslr", if p.aslr { "yes" } else { "no" });
    kv(
        out,
        "high entropy va",
        if p.high_entropy_va { "yes" } else { "no" },
    );
    kv(out, "dep/nx", if p.nx { "yes" } else { "no" });
    kv(
        out,
        "cfg",
        if p.cfg_flag || h.as_ref().map(|h| h.cfg).unwrap_or(false) {
            "yes"
        } else {
            "no"
        },
    );
    kv(
        out,
        "canary",
        if h.as_ref().map(|h| h.security_cookie).unwrap_or(false) {
            "yes"
        } else {
            "no"
        },
    );
    if p.bits == 32 {
        kv(
            out,
            "safe seh",
            if h.as_ref().map(|h| h.seh_table).unwrap_or(false) {
                "yes"
            } else {
                "no"
            },
        );
    }

    if !p.imports.is_empty() {
        section(out, "imports");
        for (dll, count) in &p.imports {
            out.push_str(&format!("  {:<32}{} functions\n", clean(dll), count));
        }
    }
    if !p.delay_imports.is_empty() {
        section(out, "delay imports");
        for dll in &p.delay_imports {
            out.push_str(&format!("  {}\n", clean(dll)));
        }
    }
    if let Some((name, count)) = &p.exports {
        section(out, "exports");
        kv(out, "name", clean(name));
        kv(out, "functions", count.to_string());
    }
    if !p.version_info.is_empty() {
        section(out, "version resources");
        for (k, v) in &p.version_info {
            kv(out, k, clean(v));
        }
    }
    if !p.suspicious_sections.is_empty() {
        section(out, "suspicious sections");
        for s in &p.suspicious_sections {
            out.push_str(&format!("  {}\n", clean(s)));
        }
    }
    section(out, "sections");
    for s in &p.sections {
        let flags = section_flags(s.characteristics);
        out.push_str(&format!(
            "  {:<12} {:>10} bytes  entropy {:.2}  {}\n",
            clean(&s.name),
            format_size(s.raw_size as u64),
            s.entropy,
            flags
        ));
    }
}

fn section_flags(c: u32) -> String {
    let mut f = String::new();
    f.push(if c & 0x4000_0000 != 0 { 'r' } else { '-' });
    f.push(if c & 0x8000_0000 != 0 { 'w' } else { '-' });
    f.push(if c & 0x2000_0000 != 0 { 'x' } else { '-' });
    if c & 0x0000_0020 != 0 {
        f.push_str(" code");
    }
    if c & 0x0000_0040 != 0 {
        f.push_str(" data");
    }
    f
}

fn macho_section(out: &mut String, m: &MachOInfo) {
    section(out, "format");
    kv(out, "class", format!("{}-bit {}", m.bits, m.endian));
    kv(out, "type", m.filetype);
    let cpu = if m.subtype == m.cpu {
        m.cpu.to_string()
    } else {
        format!("{} {}", m.cpu, m.subtype)
    };
    kv(out, "cpu", cpu);
    if let Some(u) = &m.uuid {
        kv(out, "uuid", u);
    }
    if let Some(mo) = &m.min_os {
        kv(out, "min os", mo);
    }
    if let Some(sdk) = &m.sdk {
        kv(out, "sdk", sdk);
    }
    if let Some(entry) = m.entry {
        kv(out, "entry off", format!("0x{entry:x}"));
    }
    kv(out, "pie", if m.pie { "yes" } else { "no" });
    kv(
        out,
        "stack",
        if m.stack_exec {
            "executable"
        } else {
            "non-executable"
        },
    );
    kv(
        out,
        "code signature",
        if m.code_signature {
            "present"
        } else {
            "absent"
        },
    );
    if let Some(c) = &m.cdhash {
        kv(out, "cdhash", c);
    }
    if let Some(c) = m.encrypted {
        kv(out, "encrypted", format!("yes (cryptid {c})"));
    }
    if !m.arches.is_empty() {
        kv(
            out,
            "universal",
            format!("{} architectures", m.arches.len()),
        );
        for (cpu, off, size) in &m.arches {
            out.push_str(&format!(
                "    {:<28}offset {:<10} size {}\n",
                cpu,
                off,
                format_size(*size)
            ));
        }
    }

    section(out, "linkage");
    if let Some(id) = &m.id_dylib {
        kv(out, "install name", clean(id));
    }
    for (dylib, ver) in &m.dylibs {
        kv(out, "dylib", format!("{} ({})", clean(dylib), ver));
    }
    for rpath in &m.rpaths {
        kv(out, "rpath", clean(rpath));
    }
}

fn zip_section(out: &mut String, z: &ZipInfo, list_all: bool) {
    section(out, "archive");
    kv(out, "entries", z.entries.to_string());
    if z.uncomp_total > 0 {
        let ratio = z.uncomp_total as f64 / z.comp_total.max(1) as f64;
        let mut v = format!("{} bytes ({ratio:.1}x)", format_size(z.uncomp_total));
        if ratio > 100.0 {
            v.push_str(", suspicious compression ratio");
        }
        kv(out, "uncompressed", v);
    }
    let subtype = classify_zip(z);
    if !subtype.is_empty() {
        kv(out, "type", subtype);
    }
    if z.encrypted > 0 {
        kv(out, "encrypted", format!("{} entries", z.encrypted));
    }
    if z.verification_truncated {
        kv(out, "integrity", "verification truncated");
    }
    if let Some(c) = &z.comment {
        kv(out, "comment", clean(c));
    }
    if !z.suspicious.is_empty() {
        section(out, "suspicious entries");
        for s in &z.suspicious {
            out.push_str(&format!("  {}\n", clean(s)));
        }
    }
    if let Some(major) = z.class_major {
        let v = crate::magic::java_class_version(major)
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("major {major}"));
        kv(out, "class version", v);
    }
    for (k, v) in &z.manifest {
        kv(out, &format!("manifest.{k}"), clean(v));
    }
    for (k, v) in &z.pom {
        kv(out, &format!("pom.{k}"), clean(v));
    }
    for (k, v) in &z.dist_info {
        kv(out, &format!("dist.{k}"), clean(v));
    }
    let names = match (list_all, &z.listing) {
        (true, Some(listing)) => listing.as_slice(),
        _ => z.names.as_slice(),
    };
    if !names.is_empty() {
        section(out, "entries");
        let limit = if list_all {
            names.len()
        } else {
            DEFAULT_LIST_LIMIT
        };
        for n in names.iter().take(limit) {
            out.push_str(&format!("  {}\n", clean(n)));
        }
        if !list_all && z.entries > limit {
            out.push_str(&format!("  ... {} more\n", z.entries - limit));
        }
        if list_all && z.listing_truncated {
            out.push_str(&format!("  listing truncated at {} entries\n", names.len()));
        }
    }
}

fn archive_section(out: &mut String, a: &ArchiveReport, list_all: bool) {
    section(out, "archive");
    kv(out, "kind", a.kind);
    if let Some(g) = &a.gzip {
        kv(
            out,
            "compressed",
            format!("{} bytes", format_size(g.comp_len)),
        );
        if g.members > 1 {
            kv(out, "members", g.members.to_string());
            kv(
                out,
                "uncompressed",
                format!("{} bytes", format_size(g.total_uncompressed)),
            );
        }
        let name = g
            .name
            .as_ref()
            .map(|n| clean(n))
            .unwrap_or_else(|| "(none)".into());
        kv(out, "original name", name);
        if g.mtime != 0 {
            kv(out, "mtime", format_timestamp(g.mtime as i64, 0));
        }
        kv(out, "os", crate::archive::gzip_os(g.os));
        if let Some(c) = &g.crc32 {
            let ok = match g.crc_ok {
                Some(true) => " (ok)",
                Some(false) => " (MISMATCH)",
                None => "",
            };
            kv(out, "crc32", format!("{c}{ok}"));
        }
        if let Some(i) = g.isize {
            let ok = match g.isize_ok {
                Some(true) => " (ok)",
                Some(false) => " (MISMATCH)",
                None => "",
            };
            kv(out, "isize", format!("{} bytes{ok}", format_size(i as u64)));
        }
        if let Some(c) = &g.comment {
            kv(out, "comment", clean(c));
        }
    }
    if a.total_entries > 0 {
        kv(out, "entries", a.total_entries.to_string());
        let limit = if list_all {
            a.entries.len()
        } else {
            DEFAULT_LIST_LIMIT
        };
        for e in a.entries.iter().take(limit) {
            let mut line = format!(
                "  {} {:>10}  {:04o}  {}",
                e.kind,
                format_size(e.size),
                e.mode & 0o7777,
                clean(&e.name)
            );
            if let Some(link) = &e.link {
                line.push_str(&format!(" -> {}", clean(link)));
            }
            line.push('\n');
            out.push_str(&line);
        }
        if !list_all && a.total_entries > limit {
            out.push_str(&format!("  ... {} more\n", a.total_entries - limit));
        }
    }
    if a.truncated {
        out.push_str("  listing may be incomplete (truncated)\n");
    }
    for n in &a.notes {
        out.push_str(&format!("  - {}\n", clean(n)));
    }
}

fn classify_zip(z: &ZipInfo) -> String {
    let has = |name: &str| z.names.iter().any(|n| n == name);
    let any_ends = |suffix: &str| z.names.iter().any(|n| n.ends_with(suffix));
    if any_ends(".dist-info/WHEEL") {
        "Python wheel".into()
    } else if has("AndroidManifest.xml") {
        "Android package (APK)".into()
    } else if has("META-INF/MANIFEST.MF") || z.class_major.is_some() {
        "Java archive".into()
    } else if has("[Content_Types].xml") {
        "Office Open XML document".into()
    } else if has("mimetype") {
        "OpenDocument".into()
    } else {
        "ZIP archive".into()
    }
}

pub fn brief(a: &Analysis) -> String {
    let mut s = format!(
        "{}: {} {} bytes, {}",
        clean(&a.path),
        a.kind,
        a.size,
        a.magic.description
    );
    for (algo, h) in &a.hashes {
        s.push_str(&format!("  {}={}", algo.name(), h));
    }
    s.push('\n');
    s
}

#[allow(dead_code)]
pub fn json_array(items: &[Analysis]) -> String {
    let mut out = String::new();
    J::Arr(items.iter().map(json_value).collect()).write(&mut out);
    out.push('\n');
    out
}

pub fn json_error_value(path: &str, error: &str) -> J {
    J::obj(vec![
        ("tool", J::s(TOOL)),
        ("path", J::s(path)),
        ("ok", J::Bool(false)),
        ("error", J::s(error)),
    ])
}

pub fn json_value(a: &Analysis) -> J {
    json_value_with(a, false)
}

pub fn json_value_with(a: &Analysis, list_all: bool) -> J {
    let mut root: Vec<(&str, J)> = Vec::new();
    root.push(("tool", J::s(TOOL)));
    root.push(("path", J::s(&a.path)));
    if let Some(t) = &a.symlink_target {
        root.push(("symlink_target", J::s(t)));
    }
    root.push(("kind", J::s(&a.kind)));
    root.push(("size", J::UInt(a.size)));
    if let Some(mode) = a.mode {
        root.push(("mode", J::s(format!("{:04o}", mode & 0o7777))));
    }
    if let Some(uid) = a.uid {
        root.push(("uid", J::UInt(uid as u64)));
    }
    if let Some(gid) = a.gid {
        root.push(("gid", J::UInt(gid as u64)));
    }
    if let Some(inode) = a.inode {
        root.push(("inode", J::UInt(inode)));
    }
    if let Some(n) = a.nlink {
        root.push(("nlink", J::UInt(n)));
    }
    if let Some((s, ns)) = a.mtime {
        root.push(("mtime", J::s(format_timestamp(s, ns))));
    }
    if let Some((s, ns)) = a.ctime {
        root.push(("ctime", J::s(format_timestamp(s, ns))));
    }
    if let Some((s, ns)) = a.atime {
        root.push(("atime", J::s(format_timestamp(s, ns))));
    }
    root.push((
        "magic",
        J::obj(vec![
            ("description", J::s(&a.magic.description)),
            ("mime", J::s(&a.magic.mime)),
        ]),
    ));
    if let Some(e) = a.entropy {
        root.push(("entropy", J::F(e)));
    }
    root.push((
        "hashes",
        J::Obj(
            a.hashes
                .iter()
                .map(|(algo, h)| (algo.name().to_string(), J::s(h)))
                .collect(),
        ),
    ));

    let format = match &a.format {
        FormatData::Elf(e) => elf_json(e),
        FormatData::Pe(p) => pe_json(p),
        FormatData::MachO(m) => macho_json(m),
        FormatData::Zip(z) => zip_json(z, list_all),
        FormatData::Archive(a) => archive_json(a),
        FormatData::Info(title, fields) => {
            let mut pairs: Vec<(String, J)> = vec![("type".to_string(), J::s(*title))];
            pairs.extend(fields.iter().map(|(k, v)| (k.clone(), J::s(v))));
            J::Obj(pairs)
        }
        FormatData::None => J::Null,
    };
    root.push(("format", format));

    if let Some(g) = go_of(a) {
        let mut go: Vec<(&str, J)> = vec![("version", J::s(&g.version))];
        if let Some(p) = &g.path {
            go.push(("path", J::s(p)));
        }
        if let Some((mp, mv)) = &g.main {
            go.push((
                "main",
                J::obj(vec![("path", J::s(mp)), ("version", J::s(mv))]),
            ));
        }
        go.push((
            "deps",
            J::arr(
                g.deps
                    .iter()
                    .map(|(p, v)| J::obj(vec![("path", J::s(p)), ("version", J::s(v))])),
            ),
        ));
        go.push((
            "settings",
            J::Obj(
                g.settings
                    .iter()
                    .map(|(k, v)| (k.clone(), J::s(v)))
                    .collect(),
            ),
        ));
        root.push((
            "go",
            J::Obj(go.into_iter().map(|(k, v)| (k.to_string(), v)).collect()),
        ));
    }

    root.push(("toolchain", J::arr(a.toolchain.iter().map(|t| J::s(t)))));
    root.push((
        "languages",
        J::arr(a.languages.iter().map(|l| {
            J::obj(vec![
                ("name", J::s(&l.name)),
                ("version", J::opt(l.version.clone())),
                ("confidence", J::s(l.confidence)),
                ("evidence", J::arr(l.evidence.iter().map(|e| J::s(e)))),
            ])
        })),
    ));
    root.push((
        "libraries",
        J::arr(
            a.banners
                .iter()
                .map(|(l, v)| J::obj(vec![("name", J::s(l)), ("version", J::s(v))])),
        ),
    ));
    root.push(("notes", J::arr(a.notes.iter().map(|n| J::s(n)))));

    J::Obj(root.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

#[allow(dead_code)]
pub fn json(a: &Analysis) -> String {
    let mut out = String::new();
    json_value(a).write(&mut out);
    out.push('\n');
    out
}

fn elf_json(e: &ElfInfo) -> J {
    J::obj(vec![
        ("type", J::s("elf")),
        ("bits", J::UInt(e.bits as u64)),
        ("endian", J::s(e.endian)),
        ("machine", J::s(e.machine)),
        ("object_type", J::s(e.etype)),
        ("osabi", J::s(&e.osabi)),
        ("entry", J::s(format!("0x{:x}", e.entry))),
        ("dynamic", J::Bool(e.dynamic)),
        ("pie", J::Bool(e.pie)),
        ("stripped", J::Bool(e.stripped)),
        ("debug_info", J::Bool(e.has_debug)),
        ("interpreter", J::opt(e.interpreter.clone())),
        ("libc", J::opt(e.libc.clone())),
        ("soname", J::opt(e.soname.clone())),
        ("rpath", J::opt(e.rpath.clone())),
        ("runpath", J::opt(e.runpath.clone())),
        ("build_id", J::opt(e.build_id.clone())),
        ("package_note", J::opt(e.package_note.clone())),
        ("debug_link", J::opt(e.debug_link.clone())),
        ("needed", J::arr(e.needed.iter().map(|n| J::s(n)))),
        (
            "requires",
            J::Obj(
                e.min_versions
                    .iter()
                    .map(|(k, v)| (k.clone(), J::s(v.clone())))
                    .collect(),
            ),
        ),
        (
            "library_versions",
            J::Obj(
                e.lib_versions
                    .iter()
                    .map(|(k, v)| (k.clone(), J::arr(v.iter().map(|s| J::s(s.clone())))))
                    .collect(),
            ),
        ),
        (
            "hardening",
            J::obj(vec![
                ("stack", J::s(e.hardening.stack)),
                ("relro", J::s(e.hardening.relro)),
                ("canary", J::Bool(e.hardening.canary)),
                ("fortify", J::Bool(e.hardening.fortify)),
                ("cet_ibt", J::Bool(e.hardening.cet_ibt)),
                ("cet_shstk", J::Bool(e.hardening.cet_shstk)),
                ("bti", J::Bool(e.hardening.bti)),
                ("pac", J::Bool(e.hardening.pac)),
            ]),
        ),
        ("comment", J::arr(e.comment.iter().map(|c| J::s(c)))),
    ])
}

fn pe_json(p: &PeInfo) -> J {
    J::obj(vec![
        ("type", J::s("pe")),
        ("machine", J::s(p.machine)),
        ("bits", J::UInt(p.bits as u64)),
        ("subsystem", J::s(p.subsystem)),
        ("dll", J::Bool(p.dll)),
        ("timestamp", J::UInt(p.timestamp as u64)),
        ("entry", J::s(format!("0x{:x}", p.entry))),
        ("image_base", J::s(format!("0x{:x}", p.image_base))),
        ("clr", J::opt(p.clr.clone())),
        ("signed", J::Bool(p.signed)),
        ("cert_sha256", J::opt(p.cert_sha256.clone())),
        ("checksum_ok", p.checksum_ok.map(J::Bool).unwrap_or(J::Null)),
        (
            "tls_callbacks",
            p.tls_callbacks
                .map(|n| J::UInt(n as u64))
                .unwrap_or(J::Null),
        ),
        ("pdb", J::opt(p.pdb_path.clone())),
        ("pdb_guid", J::opt(p.pdb_guid.clone())),
        ("pdb_age", J::opt(p.pdb_age.map(|a| a.to_string()))),
        (
            "rich_header",
            match &p.rich {
                Some(r) => J::obj(vec![
                    ("key", J::s(format!("0x{:08x}", r.key))),
                    ("checksum_ok", J::Bool(r.checksum_ok)),
                    (
                        "entries",
                        J::arr(r.entries.iter().map(|(prod, build, count)| {
                            J::obj(vec![
                                ("product", J::s(format!("0x{prod:04x}"))),
                                ("build", J::UInt(*build as u64)),
                                ("count", J::UInt(*count as u64)),
                            ])
                        })),
                    ),
                ]),
                None => J::Null,
            },
        ),
        ("overlay_bytes", J::UInt(p.overlay)),
        ("coff_symbols", J::UInt(p.coff_symbols as u64)),
        ("nx", J::Bool(p.nx)),
        ("aslr", J::Bool(p.aslr)),
        ("high_entropy_va", J::Bool(p.high_entropy_va)),
        (
            "canary",
            J::Bool(
                p.load_config
                    .as_ref()
                    .map(|l| l.security_cookie)
                    .unwrap_or(false),
            ),
        ),
        (
            "cfg",
            J::Bool(p.cfg_flag || p.load_config.as_ref().map(|l| l.cfg).unwrap_or(false)),
        ),
        (
            "imports",
            J::Obj(
                p.imports
                    .iter()
                    .map(|(d, c)| (d.clone(), J::UInt(*c as u64)))
                    .collect(),
            ),
        ),
        (
            "delay_imports",
            J::arr(p.delay_imports.iter().map(|d| J::s(d))),
        ),
        (
            "exports",
            match &p.exports {
                Some((n, c)) => J::obj(vec![("name", J::s(n)), ("count", J::UInt(*c as u64))]),
                None => J::Null,
            },
        ),
        (
            "version_info",
            J::Obj(
                p.version_info
                    .iter()
                    .map(|(k, v)| (k.clone(), J::s(v)))
                    .collect(),
            ),
        ),
        (
            "sections",
            J::arr(p.sections.iter().map(|s| {
                J::obj(vec![
                    ("name", J::s(&s.name)),
                    ("raw_size", J::UInt(s.raw_size as u64)),
                    ("entropy", J::F(s.entropy)),
                    ("characteristics", J::UInt(s.characteristics as u64)),
                ])
            })),
        ),
        (
            "suspicious_sections",
            J::arr(p.suspicious_sections.iter().map(|s| J::s(s))),
        ),
    ])
}

fn macho_json(m: &MachOInfo) -> J {
    J::obj(vec![
        ("type", J::s("macho")),
        ("cpu", J::s(m.cpu)),
        ("subtype", J::s(&m.subtype)),
        ("bits", J::UInt(m.bits as u64)),
        ("endian", J::s(m.endian)),
        ("object_type", J::s(m.filetype)),
        ("uuid", J::opt(m.uuid.clone())),
        ("min_os", J::opt(m.min_os.clone())),
        ("sdk", J::opt(m.sdk.clone())),
        ("pie", J::Bool(m.pie)),
        ("stack_exec", J::Bool(m.stack_exec)),
        ("code_signature", J::Bool(m.code_signature)),
        ("cdhash", J::opt(m.cdhash.clone())),
        ("encrypted", J::Bool(m.encrypted.is_some())),
        ("id_dylib", J::opt(m.id_dylib.clone())),
        (
            "dylibs",
            J::arr(
                m.dylibs
                    .iter()
                    .map(|(d, v)| J::obj(vec![("path", J::s(d)), ("version", J::s(v))])),
            ),
        ),
        ("rpaths", J::arr(m.rpaths.iter().map(|r| J::s(r)))),
        (
            "arches",
            J::arr(m.arches.iter().map(|(cpu, off, size)| {
                J::obj(vec![
                    ("cpu", J::s(cpu)),
                    ("offset", J::UInt(*off)),
                    ("size", J::UInt(*size)),
                ])
            })),
        ),
    ])
}

fn archive_json(a: &ArchiveReport) -> J {
    J::obj(vec![
        ("type", J::s("archive")),
        ("kind", J::s(a.kind)),
        (
            "gzip",
            match &a.gzip {
                Some(g) => J::obj(vec![
                    ("mtime", J::UInt(g.mtime as u64)),
                    ("name", J::opt(g.name.clone())),
                    ("comment", J::opt(g.comment.clone())),
                    ("os", J::s(crate::archive::gzip_os(g.os))),
                    ("comp_size", J::UInt(g.comp_len)),
                    ("members", J::UInt(g.members as u64)),
                    ("total_uncompressed", J::UInt(g.total_uncompressed)),
                    ("crc32", J::opt(g.crc32.clone())),
                    ("crc_ok", g.crc_ok.map(J::Bool).unwrap_or(J::Null)),
                    (
                        "isize",
                        g.isize.map(|i| J::UInt(i as u64)).unwrap_or(J::Null),
                    ),
                    ("isize_ok", g.isize_ok.map(J::Bool).unwrap_or(J::Null)),
                ]),
                None => J::Null,
            },
        ),
        (
            "entries",
            J::arr(a.entries.iter().map(|e| {
                J::obj(vec![
                    ("name", J::s(&e.name)),
                    ("link", J::opt(e.link.clone())),
                    ("kind", J::s(e.kind.to_string())),
                    ("size", J::UInt(e.size)),
                    ("mode", J::s(format!("{:04o}", e.mode & 0o7777))),
                    ("mtime", J::s(format_timestamp(e.mtime as i64, 0))),
                ])
            })),
        ),
        ("total_entries", J::UInt(a.total_entries as u64)),
        ("truncated", J::Bool(a.truncated)),
        (
            "listing_truncated",
            J::Bool(a.entries.len() < a.total_entries || a.truncated),
        ),
        ("notes", J::arr(a.notes.iter().map(|n| J::s(n)))),
    ])
}

fn zip_json(z: &ZipInfo, list_all: bool) -> J {
    let sample: &[String] = if list_all {
        z.listing.as_deref().unwrap_or(&z.names)
    } else {
        &z.names
    };
    let limit = if list_all { usize::MAX } else { 50 };
    let listing_truncated = z.listing_truncated || z.entries > sample.len() || sample.len() > limit;
    J::obj(vec![
        ("type", J::s("zip")),
        ("entries", J::UInt(z.entries as u64)),
        ("comp_total", J::UInt(z.comp_total)),
        ("uncomp_total", J::UInt(z.uncomp_total)),
        ("subtype", J::s(classify_zip(z))),
        ("encrypted", J::UInt(z.encrypted as u64)),
        ("verification_truncated", J::Bool(z.verification_truncated)),
        ("suspicious", J::arr(z.suspicious.iter().map(|s| J::s(s)))),
        ("comment", J::opt(z.comment.clone())),
        (
            "class_major",
            match z.class_major {
                Some(m) => J::UInt(m as u64),
                None => J::Null,
            },
        ),
        (
            "manifest",
            J::Obj(
                z.manifest
                    .iter()
                    .map(|(k, v)| (k.clone(), J::s(v)))
                    .collect(),
            ),
        ),
        (
            "pom",
            J::Obj(z.pom.iter().map(|(k, v)| (k.clone(), J::s(v))).collect()),
        ),
        (
            "dist_info",
            J::Obj(
                z.dist_info
                    .iter()
                    .map(|(k, v)| (k.clone(), J::s(v)))
                    .collect(),
            ),
        ),
        (
            "sample_entries",
            J::arr(sample.iter().take(limit).map(|n| J::s(n))),
        ),
        ("listing_truncated", J::Bool(listing_truncated)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zip_info(names: Vec<String>) -> ZipInfo {
        ZipInfo {
            entries: names.len(),
            names: names.clone(),
            listing: Some(names),
            listing_truncated: false,
            verification_truncated: false,
            comment: None,
            class_major: None,
            manifest: Vec::new(),
            pom: Vec::new(),
            dist_info: Vec::new(),
            comp_total: 0,
            uncomp_total: 0,
            encrypted: 0,
            suspicious: Vec::new(),
        }
    }

    #[test]
    fn zip_listing_defaults_to_40_and_all_shows_everything() {
        let z = zip_info((0..45).map(|i| format!("file{i}.txt")).collect());
        let mut default = String::new();
        zip_section(&mut default, &z, false);
        assert!(default.contains("... 5 more"));
        assert_eq!(
            default.lines().filter(|l| l.starts_with("  file")).count(),
            40
        );

        let mut all = String::new();
        zip_section(&mut all, &z, true);
        assert!(!all.contains(" more"));
        assert_eq!(all.lines().filter(|l| l.starts_with("  file")).count(), 45);
    }

    #[test]
    fn zip_reports_truncated_verification() {
        let mut z = zip_info(vec!["a".into()]);
        z.verification_truncated = true;
        let mut human = String::new();
        zip_section(&mut human, &z, false);
        assert!(human.contains("verification truncated"));
        let mut json = String::new();
        zip_json(&z, false).write(&mut json);
        assert!(json.contains("\"verification_truncated\": true"));
    }
}
