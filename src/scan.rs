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

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::mpsc::{channel, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::hash::{Algo, Hasher};
use crate::par;
use crate::source::Source;

pub struct ScanReport {
    #[allow(dead_code)]
    pub size: u64,
    pub entropy: f64,
    pub hashes: Vec<(Algo, String)>,
}

const CHUNK: usize = 2 << 20;
const BUFFERS: usize = 4;
pub const MIN_PARALLEL: u64 = 4 << 20;

pub fn entropy_histogram(data: &[u8]) -> ([u64; 256], f64) {
    let mut hist = [[0u64; 256]; 4];
    accumulate_striped(&mut hist, data);
    let hist = merge_striped(&hist);
    (hist, entropy_of(&hist, data.len() as u64))
}

pub fn entropy_of(hist: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let t = total as f64;
    let mut e = 0.0;
    for &c in hist {
        if c > 0 {
            let p = c as f64 / t;
            e -= p * p.log2();
        }
    }
    e
}

fn accumulate_striped(hist: &mut [[u64; 256]; 4], data: &[u8]) {
    let mut it = data.chunks_exact(4);
    for c in &mut it {
        hist[0][c[0] as usize] += 1;
        hist[1][c[1] as usize] += 1;
        hist[2][c[2] as usize] += 1;
        hist[3][c[3] as usize] += 1;
    }
    for &b in it.remainder() {
        hist[0][b as usize] += 1;
    }
}

fn merge_striped(hist: &[[u64; 256]; 4]) -> [u64; 256] {
    let mut out = [0u64; 256];
    for (i, c) in out.iter_mut().enumerate() {
        *c = hist[0][i] + hist[1][i] + hist[2][i] + hist[3][i];
    }
    out
}

#[allow(dead_code)]
pub fn scan(path: &Path, algos: &[Algo]) -> io::Result<ScanReport> {
    scan_with(path, algos, !par::nested())
}

pub fn scan_with(path: &Path, algos: &[Algo], allow_parallel: bool) -> io::Result<ScanReport> {
    let (size, hashes, hist) = scan_file(path, algos, allow_parallel, true)?;
    Ok(ScanReport {
        size,
        entropy: entropy_of(&hist, size),
        hashes,
    })
}

pub fn scan_hashes(path: &Path, algos: &[Algo]) -> io::Result<(u64, Vec<(Algo, String)>)> {
    scan_hashes_with(path, algos, !par::nested())
}

pub fn scan_hashes_with(
    path: &Path,
    algos: &[Algo],
    allow_parallel: bool,
) -> io::Result<(u64, Vec<(Algo, String)>)> {
    let (size, hashes, _) = scan_file(path, algos, allow_parallel, false)?;
    Ok((size, hashes))
}

fn scan_file(
    path: &Path,
    algos: &[Algo],
    allow_parallel: bool,
    want_entropy: bool,
) -> io::Result<(u64, Vec<(Algo, String)>, [u64; 256])> {
    let src = Source::open(path)?;
    if src.is_truncated() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pseudo-file exceeds read cap; refusing partial hash",
        ));
    }
    if let Some(buf) = src.mem() {
        let (hashes, hist) = scan_mem_parts(buf, algos, want_entropy);
        return Ok((buf.len() as u64, hashes, hist));
    }
    let file = src.file().expect("file-backed source");
    let size = src.full_len();
    if algos.is_empty() || size < MIN_PARALLEL || par::threads() <= 1 || !allow_parallel {
        return scan_sequential(file, algos, want_entropy);
    }
    scan_pipeline(file, algos, want_entropy)
}

fn scan_sequential(
    file: &File,
    algos: &[Algo],
    want_entropy: bool,
) -> io::Result<(u64, Vec<(Algo, String)>, [u64; 256])> {
    let mut hashers: Vec<Hasher> = algos.iter().copied().map(Hasher::new).collect();
    let mut hist = [[0u64; 256]; 4];
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    let mut reader = file;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        for h in &mut hashers {
            h.update(chunk);
        }
        if want_entropy {
            accumulate_striped(&mut hist, chunk);
        }
        total += n as u64;
    }
    let hashes = algos
        .iter()
        .copied()
        .zip(hashers)
        .map(|(a, h)| (a, h.finalize()))
        .collect();
    Ok((total, hashes, merge_striped(&hist)))
}

enum WorkerOut {
    Hash(usize, String),
    Hist(Box<[u64; 256]>),
}

fn scan_pipeline(
    file: &File,
    algos: &[Algo],
    want_entropy: bool,
) -> io::Result<(u64, Vec<(Algo, String)>, [u64; 256])> {
    let workers = algos.len() + usize::from(want_entropy);
    let mut senders = Vec::with_capacity(workers);
    let mut receivers = Vec::with_capacity(workers);
    for _ in 0..workers {
        let (tx, rx) = sync_channel::<(usize, Arc<Vec<u8>>, usize)>(2);
        senders.push(tx);
        receivers.push(rx);
    }
    let (done_tx, done_rx) = channel::<usize>();
    let read_err: Mutex<Option<io::Error>> = Mutex::new(None);

    let (total, results) = thread::scope(|scope| -> io::Result<(u64, Vec<WorkerOut>)> {
        let mut handles = Vec::with_capacity(workers);
        for (idx, rx) in receivers.into_iter().enumerate() {
            let done_tx = done_tx.clone();
            handles.push(scope.spawn(move || -> WorkerOut {
                let out = if let Some(&algo) = algos.get(idx) {
                    let mut hasher = Hasher::new(algo);
                    while let Ok((slot, chunk, len)) = rx.recv() {
                        hasher.update(&chunk[..len]);
                        drop(chunk);
                        if done_tx.send(slot).is_err() {
                            break;
                        }
                    }
                    WorkerOut::Hash(idx, hasher.finalize())
                } else {
                    let mut hist = [[0u64; 256]; 4];
                    while let Ok((slot, chunk, len)) = rx.recv() {
                        accumulate_striped(&mut hist, &chunk[..len]);
                        drop(chunk);
                        if done_tx.send(slot).is_err() {
                            break;
                        }
                    }
                    WorkerOut::Hist(Box::new(merge_striped(&hist)))
                };
                out
            }));
        }
        drop(done_tx);

        let mut bufs: Vec<Arc<Vec<u8>>> =
            (0..BUFFERS).map(|_| Arc::new(vec![0u8; CHUNK])).collect();
        let mut free: Vec<usize> = (0..BUFFERS).rev().collect();
        let mut pending = [0usize; BUFFERS];
        let mut total = 0u64;
        let mut reader = file;
        let mut dead = false;
        loop {
            let slot = loop {
                if let Some(s) = free.pop() {
                    break s;
                }
                match done_rx.recv() {
                    Ok(s) => {
                        pending[s] -= 1;
                        if pending[s] == 0 {
                            break s;
                        }
                    }
                    Err(_) => {
                        dead = true;
                        break 0;
                    }
                }
            };
            if dead {
                break;
            }
            if Arc::get_mut(&mut bufs[slot]).is_none() {
                bufs[slot] = Arc::new(vec![0u8; CHUNK]);
            }
            let buf = Arc::get_mut(&mut bufs[slot]).expect("buffer still shared");
            match reader.read(buf) {
                Ok(0) => {
                    free.push(slot);
                    break;
                }
                Ok(n) => {
                    total += n as u64;
                    pending[slot] = workers;
                    for tx in &senders {
                        if tx.send((slot, bufs[slot].clone(), n)).is_err() {
                            dead = true;
                            break;
                        }
                    }
                    if dead {
                        break;
                    }
                }
                Err(e) => {
                    *read_err.lock().unwrap_or_else(|p| p.into_inner()) = Some(e);
                    free.push(slot);
                    break;
                }
            }
        }
        drop(senders);

        let mut out = Vec::with_capacity(workers);
        for h in handles {
            match h.join() {
                Ok(v) => out.push(v),
                Err(_) => return Err(io::Error::other("hash worker panicked")),
            }
        }
        Ok((total, out))
    })?;

    if let Some(e) = read_err.into_inner().unwrap_or_else(|p| p.into_inner()) {
        return Err(e);
    }

    let mut hashes: Vec<Option<String>> = (0..algos.len()).map(|_| None).collect();
    let mut hist = [0u64; 256];
    for r in results {
        match r {
            WorkerOut::Hash(i, d) => hashes[i] = Some(d),
            WorkerOut::Hist(h) => hist = *h,
        }
    }
    let hashes = algos
        .iter()
        .copied()
        .zip(hashes)
        .map(|(a, d)| (a, d.unwrap_or_default()))
        .collect();
    Ok((total, hashes, hist))
}

pub fn scan_mem(buf: &[u8], algos: &[Algo]) -> ScanReport {
    let (hashes, hist) = scan_mem_parts(buf, algos, true);
    ScanReport {
        size: buf.len() as u64,
        entropy: entropy_of(&hist, buf.len() as u64),
        hashes,
    }
}

fn scan_mem_parts(
    buf: &[u8],
    algos: &[Algo],
    want_entropy: bool,
) -> (Vec<(Algo, String)>, [u64; 256]) {
    let parallel = algos.len() > 1 && buf.len() >= MIN_PARALLEL as usize && par::threads() > 1;
    let hashes = if parallel {
        par::par_map(algos.len(), |i| {
            (algos[i], crate::hash::oneshot(algos[i], buf))
        })
    } else {
        algos
            .iter()
            .map(|a| (*a, crate::hash::oneshot(*a, buf)))
            .collect()
    };
    let hist = if want_entropy {
        entropy_histogram(buf).0
    } else {
        [0u64; 256]
    };
    (hashes, hist)
}

pub fn hash_reader<R: Read>(mut r: R, algos: &[Algo]) -> io::Result<(u64, Vec<(Algo, String)>)> {
    let mut hashers: Vec<Hasher> = algos.iter().copied().map(Hasher::new).collect();
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        for h in &mut hashers {
            h.update(&buf[..n]);
        }
        total += n as u64;
    }
    Ok((
        total,
        algos
            .iter()
            .copied()
            .zip(hashers)
            .map(|(a, h)| (a, h.finalize()))
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn big_file_pipeline_matches_sequential() {
        let path = std::env::temp_dir().join(format!("forensic-scan-{}.bin", std::process::id()));
        let mut data = vec![0u8; (6 << 20) + 12345];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i * 31 + (i >> 8)) % 251) as u8;
        }
        std::fs::write(&path, &data).unwrap();
        let algos = Algo::all();
        let got = scan(&path, &algos).unwrap();
        let (size, want) = hash_reader(&data[..], &algos).unwrap();
        assert_eq!(got.size, size);
        assert_eq!(got.hashes, want);
        let (_, entropy) = entropy_histogram(&data);
        assert!((got.entropy - entropy).abs() < 1e-12);
        assert_eq!(scan_hashes(&path, &algos).unwrap().1, want);
        let mem = scan_mem(&data, &algos);
        assert_eq!(mem.hashes, want);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn small_file_uses_sequential_path() {
        let path = std::env::temp_dir().join(format!("forensic-small-{}.bin", std::process::id()));
        std::fs::write(&path, b"hello world\n").unwrap();
        let got = scan(&path, &Algo::all()).unwrap();
        assert_eq!(got.size, 12);
        assert_eq!(got.hashes.len(), 5);
        assert_eq!(scan_hashes(&path, &Algo::all()).unwrap().1, got.hashes);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn empty_file_hashes_are_known() {
        let path = std::env::temp_dir().join(format!("forensic-empty-{}.bin", std::process::id()));
        std::fs::write(&path, b"").unwrap();
        let got = scan(&path, &[Algo::Md5, Algo::Sha256]).unwrap();
        assert_eq!(got.size, 0);
        assert_eq!(got.entropy, 0.0);
        assert_eq!(got.hashes[0].1, "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            got.hashes[1].1,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        std::fs::remove_file(&path).unwrap();
    }
}
