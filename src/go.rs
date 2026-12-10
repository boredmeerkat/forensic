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

use crate::source::Source;
use crate::util::{u32le, u64le};

pub const MAGIC: &[u8] = b"\xff Go buildinf:";

pub struct GoBuild {
    pub version: String,
    pub path: Option<String>,
    pub main: Option<(String, String)>,
    pub deps: Vec<(String, String)>,
    pub settings: Vec<(String, String)>,
}

pub type Mapper<'a> = dyn Fn(u64) -> Option<u64> + 'a;

pub fn looks_go(src: &Source) -> bool {
    let Ok(head) = src.read(0, 1 << 20) else {
        return false;
    };
    const SIGN: &[&[u8]] = &[MAGIC, b"Go build", b"go1."];
    SIGN.iter()
        .any(|s| crate::util::find_sub(&head, s).is_some())
}

pub fn find_and_parse_multi(src: &Source, ranges: &[(u64, u64)], map: &Mapper) -> Option<GoBuild> {
    for &(from, to) in ranges {
        let mut cursor = from;
        while cursor < to {
            let off = match src.find(MAGIC, cursor, to) {
                Ok(Some(o)) => o,
                _ => break,
            };
            if let Some(g) = parse_at(src, off, map) {
                return Some(g);
            }
            cursor = off + 1;
        }
    }
    None
}

fn parse_at(src: &Source, off: u64, map: &Mapper) -> Option<GoBuild> {
    let header = src.read(off, 32).ok()?;
    if header.len() < 32 || &header[..MAGIC.len()] != MAGIC {
        return None;
    }
    let ptr_size = header[14] as usize;
    let flags = header[15];
    let be = flags & 1 != 0;
    let (vers, modinfo) = if flags & 2 != 0 {
        let (vers, addr) = decode_varint_string(src, off + 32)?;
        let (modinfo, _) = decode_varint_string(src, addr)?;
        (vers, modinfo)
    } else {
        let read_word = |b: &[u8], o: usize| -> Option<u64> {
            match (ptr_size, be) {
                (4, false) => Some(u32le(b, o) as u64),
                (8, false) => Some(u64le(b, o)),
                (4, true) => Some(u32::from_be_bytes([
                    *b.get(o)?,
                    *b.get(o + 1)?,
                    *b.get(o + 2)?,
                    *b.get(o + 3)?,
                ]) as u64),
                (8, true) => {
                    let mut arr = [0u8; 8];
                    for (i, a) in arr.iter_mut().enumerate() {
                        *a = *b.get(o + i)?;
                    }
                    Some(u64::from_be_bytes(arr))
                }
                _ => None,
            }
        };
        let vers_ptr = read_word(&header, 16)?;
        let mod_ptr = read_word(&header, 16 + ptr_size)?;
        (
            read_go_string(src, vers_ptr, ptr_size, be, map)?,
            read_go_string(src, mod_ptr, ptr_size, be, map).unwrap_or_default(),
        )
    };
    let version = trim_nul(&vers);
    if version.is_empty() || version.len() > 128 {
        return None;
    }
    Some(parse_modinfo(&version, &modinfo))
}

fn decode_varint_string(src: &Source, off: u64) -> Option<(String, u64)> {
    let buf = src.read(off, 16).ok()?;
    let (len, n) = uvarint(&buf)?;
    if len > 64 * 1024 * 1024 {
        return None;
    }
    let data = src.read(off + n as u64, len).ok()?;
    if data.len() < len as usize {
        return None;
    }
    Some((
        String::from_utf8_lossy(&data).into_owned(),
        off + n as u64 + len,
    ))
}

fn uvarint(b: &[u8]) -> Option<(u64, usize)> {
    let mut x = 0u64;
    let mut s = 0u32;
    for (i, &byte) in b.iter().enumerate().take(10) {
        if byte < 0x80 {
            if i == 9 && byte > 1 {
                return None;
            }
            return Some((x | (byte as u64) << s, i + 1));
        }
        x |= ((byte & 0x7f) as u64) << s;
        s += 7;
    }
    None
}

fn read_go_string(
    src: &Source,
    addr: u64,
    ptr_size: usize,
    be: bool,
    map: &Mapper,
) -> Option<String> {
    let off = map(addr)?;
    let hdr = src.read(off, (2 * ptr_size) as u64).ok()?;
    if hdr.len() < 2 * ptr_size {
        return None;
    }
    let read_word = |b: &[u8], o: usize| -> u64 {
        if be {
            match ptr_size {
                4 => u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as u64,
                _ => {
                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(&b[o..o + 8]);
                    u64::from_be_bytes(arr)
                }
            }
        } else {
            u32le(b, o) as u64
        }
    };
    let data_addr = read_word(&hdr, 0);
    let data_len = if ptr_size == 8 {
        if be {
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&hdr[8..16]);
            u64::from_be_bytes(arr)
        } else {
            u64le(&hdr, 8)
        }
    } else {
        read_word(&hdr, 4)
    };
    if data_len > 64 * 1024 * 1024 {
        return None;
    }
    let data_off = map(data_addr)?;
    let data = src.read(data_off, data_len).ok()?;
    Some(String::from_utf8_lossy(&data).into_owned())
}

fn trim_nul(s: &str) -> String {
    s.trim_end_matches('\0').to_string()
}

fn parse_modinfo(version: &str, modinfo: &str) -> GoBuild {
    let mut info = GoBuild {
        version: version.to_string(),
        path: None,
        main: None,
        deps: Vec::new(),
        settings: Vec::new(),
    };
    let body = match modinfo.find("path\t").or_else(|| modinfo.find("mod\t")) {
        Some(i) => &modinfo[i..],
        None => return info,
    };
    for line in body.split('\n') {
        if let Some(rest) = line.strip_prefix("path\t") {
            if info.path.is_none() {
                info.path = Some(trim_nul(rest).to_string());
            }
        } else if let Some(rest) = line.strip_prefix("mod\t") {
            let parts: Vec<&str> = rest.split('\t').collect();
            if !parts.is_empty() {
                let v = parts
                    .get(1)
                    .copied()
                    .unwrap_or("")
                    .trim_end_matches('\0')
                    .to_string();
                info.main = Some((parts[0].to_string(), v));
            }
        } else if let Some(rest) = line.strip_prefix("dep\t") {
            let parts: Vec<&str> = rest.split('\t').collect();
            if !parts.is_empty() {
                let p = parts[0].to_string();
                let v = parts
                    .get(1)
                    .copied()
                    .unwrap_or("")
                    .trim_end_matches('\0')
                    .to_string();
                if !info.deps.iter().any(|(dp, _)| dp == &p) {
                    info.deps.push((p, v));
                }
            }
        } else if let Some(rest) = line.strip_prefix("build\t") {
            if let Some((k, v)) = rest.split_once('=') {
                let k = k.to_string();
                let v = v.trim_end_matches('\0').to_string();
                if !info.settings.iter().any(|(dk, _)| dk == &k) {
                    info.settings.push((k, v));
                }
            }
        }
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_go_markers() {
        assert!(looks_go(&Source::from_mem(b"....Go build....".to_vec())));
        assert!(looks_go(&Source::from_mem(b"....go1.21.3....".to_vec())));
        assert!(looks_go(&Source::from_mem(MAGIC.to_vec())));
        assert!(!looks_go(&Source::from_mem(vec![0u8; 4096])));
    }

    #[test]
    fn looks_go_only_scans_first_mib() {
        let mut d = vec![0u8; (1 << 20) + 64];
        d.extend_from_slice(b"Go build");
        assert!(!looks_go(&Source::from_mem(d)));
    }

    #[test]
    fn parses_synthetic_buildinfo() {
        let modinfo = "path\texample.com/app\nmod\texample.com/app\tv1.2.3\ndep\tx/y\tv9.9.9\nbuild\t-ldflags=-s\n";
        let mut d = vec![0u8; 32];
        d[..MAGIC.len()].copy_from_slice(MAGIC);
        d[14] = 8;
        d[15] = 0;
        d[16..24].copy_from_slice(&32u64.to_le_bytes());
        d[24..32].copy_from_slice(&48u64.to_le_bytes());
        d.resize(96 + modinfo.len(), 0);
        d[32..40].copy_from_slice(&64u64.to_le_bytes());
        d[40..48].copy_from_slice(&8u64.to_le_bytes());
        d[48..56].copy_from_slice(&96u64.to_le_bytes());
        d[56..64].copy_from_slice(&(modinfo.len() as u64).to_le_bytes());
        d[64..72].copy_from_slice(b"go1.21.3");
        d[96..96 + modinfo.len()].copy_from_slice(modinfo.as_bytes());
        let g = parse_at(&Source::from_mem(d.clone()), 0, &|a| Some(a)).unwrap();
        assert_eq!(g.version, "go1.21.3");
        assert_eq!(g.path.as_deref(), Some("example.com/app"));
        assert_eq!(
            g.main.as_ref().map(|(p, v)| (p.as_str(), v.as_str())),
            Some(("example.com/app", "v1.2.3"))
        );
        assert_eq!(g.deps, vec![("x/y".to_string(), "v9.9.9".to_string())]);
        assert_eq!(g.settings, vec![("-ldflags".to_string(), "-s".to_string())]);

        for n in 0..d.len() {
            let _ = parse_at(&Source::from_mem(d[..n].to_vec()), 0, &|a| Some(a));
        }
    }
}
