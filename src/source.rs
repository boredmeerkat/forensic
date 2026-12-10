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

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::FileExt;

const MEM_THRESHOLD: u64 = 8 * 1024 * 1024;
pub const MAX_READ: u64 = 256 * 1024 * 1024;
const VIRTUAL_READ_CAP: u64 = MEM_THRESHOLD;
const VIRTUAL_TIMEOUT: Duration = Duration::from_millis(500);

enum Backing {
    Mem(Vec<u8>),
    File { file: File, len: u64 },
}

pub struct Source {
    backing: Backing,
    limit: Option<u64>,
    truncated: bool,
}

impl Source {
    pub fn open(path: &Path) -> io::Result<Source> {
        let link = fs::symlink_metadata(path)?;
        let final_symlink = link.file_type().is_symlink();
        let meta = if final_symlink {
            fs::metadata(path)?
        } else {
            link
        };
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        let virtual_path = is_virtual_location(path, final_symlink);
        let mut file = open_read(path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        if virtual_path {
            let mut buf = read_virtual(file)?;
            let truncated = buf.len() as u64 > VIRTUAL_READ_CAP;
            if truncated {
                buf.truncate(VIRTUAL_READ_CAP as usize);
            }
            return Ok(Source {
                backing: Backing::Mem(buf),
                limit: None,
                truncated,
            });
        }
        let len = meta.len();
        if len <= MEM_THRESHOLD {
            let mut buf = Vec::with_capacity(len as usize);
            (&file).take(MEM_THRESHOLD + 1).read_to_end(&mut buf)?;
            if buf.len() as u64 <= MEM_THRESHOLD {
                return Ok(Source {
                    backing: Backing::Mem(buf),
                    limit: None,
                    truncated: false,
                });
            }
            let len = file.metadata()?.len();
            file.seek(SeekFrom::Start(0))?;
            return Ok(Source {
                backing: Backing::File { file, len },
                limit: None,
                truncated: false,
            });
        }
        Ok(Source {
            backing: Backing::File { file, len },
            limit: None,
            truncated: false,
        })
    }

    pub fn from_mem(buf: Vec<u8>) -> Source {
        Source {
            backing: Backing::Mem(buf),
            limit: None,
            truncated: false,
        }
    }

    pub fn capped(&self, max: u64) -> io::Result<Source> {
        let limit = Some(match self.limit {
            Some(current) => current.min(max),
            None => max,
        });
        let backing = match &self.backing {
            Backing::Mem(buf) => Backing::Mem(buf.clone()),
            Backing::File { file, len } => Backing::File {
                file: file.try_clone()?,
                len: *len,
            },
        };
        Ok(Source {
            backing,
            limit,
            truncated: self.truncated,
        })
    }

    fn backing_len(&self) -> u64 {
        match &self.backing {
            Backing::Mem(buf) => buf.len() as u64,
            Backing::File { len, .. } => *len,
        }
    }

    pub fn len(&self) -> u64 {
        match self.limit {
            Some(limit) => self.backing_len().min(limit),
            None => self.backing_len(),
        }
    }

    pub fn full_len(&self) -> u64 {
        self.backing_len()
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    pub fn is_file_backed(&self) -> bool {
        matches!(&self.backing, Backing::File { .. })
    }

    pub fn mem(&self) -> Option<&[u8]> {
        match &self.backing {
            Backing::Mem(buf) => Some(&buf[..self.len() as usize]),
            Backing::File { .. } => None,
        }
    }

    pub fn file(&self) -> Option<&File> {
        match &self.backing {
            Backing::Mem(_) => None,
            Backing::File { file, .. } => Some(file),
        }
    }

    pub fn read(&self, off: u64, len: u64) -> io::Result<Vec<u8>> {
        let len = len.min(MAX_READ);
        let avail = self.len().saturating_sub(off);
        let len = len.min(avail) as usize;
        match &self.backing {
            Backing::Mem(buf) => {
                let start = (off as usize).min(self.len() as usize);
                let end = (start + len).min(buf.len());
                Ok(buf[start..end].to_vec())
            }
            Backing::File { file, .. } => {
                let mut buf = vec![0u8; len];
                read_exact_at(file, &mut buf, off)?;
                Ok(buf)
            }
        }
    }

    pub fn find(&self, needle: &[u8], from: u64, to: u64) -> io::Result<Option<u64>> {
        if needle.is_empty() {
            return Ok(None);
        }
        if let Some(b) = self.mem() {
            let start = from.min(b.len() as u64) as usize;
            let end = to.min(b.len() as u64) as usize;
            if start > end {
                return Ok(None);
            }
            return Ok(crate::util::find_sub(&b[start..end], needle).map(|i| (start + i) as u64));
        }
        let total = self.len();
        let to = to.min(total);
        let chunk = 1usize << 20;
        let overlap = needle.len() - 1;
        let mut pos = from;
        let mut carry: Vec<u8> = Vec::new();
        while pos < to {
            let read_len = ((to - pos) as usize).min(chunk);
            let buf = self.read(pos, read_len as u64)?;
            if buf.is_empty() {
                break;
            }
            let mut hay = Vec::with_capacity(carry.len() + buf.len());
            hay.extend_from_slice(&carry);
            hay.extend_from_slice(&buf);
            if let Some(i) = crate::util::find_sub(&hay, needle) {
                let hit = pos.saturating_sub(carry.len() as u64) + i as u64;
                if hit >= from {
                    return Ok(Some(hit));
                }
            }
            if buf.len() <= overlap {
                carry = hay;
                if carry.len() > overlap {
                    carry.drain(..carry.len() - overlap);
                }
            } else {
                let keep = &hay[hay.len() - overlap..];
                carry.clear();
                carry.extend_from_slice(keep);
            }
            pos += read_len as u64;
            if buf.len() < read_len {
                break;
            }
        }
        Ok(None)
    }

    pub fn read_string(&self, off: u64, max: usize) -> io::Result<String> {
        let data = self.read(off, max as u64)?;
        Ok(crate::util::cstr(&data))
    }
}

#[cfg(unix)]
fn open_read(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(target_os = "linux")]
    const O_NONBLOCK: i32 = 0o4000;
    #[cfg(not(target_os = "linux"))]
    const O_NONBLOCK: i32 = 0x4;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(path)
}

#[cfg(not(unix))]
fn open_read(path: &Path) -> io::Result<File> {
    File::open(path)
}

fn read_virtual(file: File) -> io::Result<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let result = file
            .take(VIRTUAL_READ_CAP + 1)
            .read_to_end(&mut buf)
            .map(|_| buf);
        let _ = tx.send(result);
    });
    match rx.recv_timeout(VIRTUAL_TIMEOUT) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "pseudo-file read timed out",
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(io::Error::other("pseudo-file reader stopped"))
        }
    }
}

pub fn is_virtual_path(path: &Path) -> bool {
    first_component_is(path, &["proc", "sys"])
}

pub fn is_virtual_file(path: &Path) -> bool {
    let final_symlink = fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    is_virtual_location(path, final_symlink)
}

fn is_virtual_location(path: &Path, final_symlink: bool) -> bool {
    let resolve = final_symlink || first_component_is(path, &["proc", "sys", "dev"]);
    if resolve {
        path.canonicalize()
            .map(|p| is_virtual_path(&p))
            .unwrap_or_else(|_| is_virtual_path(path))
    } else {
        false
    }
}

pub fn is_virtual_tree(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        let mut names = path.components().filter_map(|c| match c {
            Component::Normal(name) => Some(name.to_string_lossy()),
            _ => None,
        });
        match names.next().as_deref() {
            Some("proc" | "sys") => true,
            Some("dev") => match names.next().as_deref() {
                None => false,
                Some("shm" | "mqueue" | "hugepages") => false,
                Some(_) => true,
            },
            _ => false,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        false
    }
}

fn first_component_is(path: &Path, names: &[&str]) -> bool {
    #[cfg(target_os = "linux")]
    {
        for component in path.components() {
            match component {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(name) => {
                    return names.contains(&name.to_string_lossy().as_ref());
                }
                _ => return false,
            }
        }
    }
    let _ = (path, names);
    false
}

#[cfg(unix)]
fn read_exact_at(file: &File, buf: &mut [u8], off: u64) -> io::Result<()> {
    let mut done = 0usize;
    while done < buf.len() {
        let n = file.read_at(&mut buf[done..], off + done as u64)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read"));
        }
        done += n;
    }
    Ok(())
}

#[cfg(not(unix))]
fn read_exact_at(file: &File, buf: &mut [u8], off: u64) -> io::Result<()> {
    let mut f = file.try_clone()?;
    f.seek(SeekFrom::Start(off))?;
    f.read_exact(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_and_sys_are_virtual_but_dev_shm_is_not() {
        assert!(is_virtual_path(Path::new("/proc/version")));
        assert!(is_virtual_path(Path::new("/sys/kernel/uevent_seqnum")));
        assert!(!is_virtual_path(Path::new("/dev/shm/file")));
        assert!(!is_virtual_path(Path::new("/run/file")));
    }

    #[test]
    fn virtual_tree_policy_allows_real_tmpfs_mounts() {
        assert!(is_virtual_tree(Path::new("/proc")));
        assert!(is_virtual_tree(Path::new("/sys")));
        assert!(!is_virtual_tree(Path::new("/dev")));
        assert!(is_virtual_tree(Path::new("/dev/pts")));
        assert!(!is_virtual_tree(Path::new("/dev/shm")));
        assert!(!is_virtual_tree(Path::new("/dev/mqueue")));
        assert!(!is_virtual_tree(Path::new("/dev/hugepages")));
        assert!(!is_virtual_tree(Path::new("/run")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_root_traversal_to_large_regular_file_is_file_backed() {
        let path = std::env::temp_dir().join(format!(
            "forensic-source-root-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let file = File::create(&path).unwrap();
        file.set_len(MEM_THRESHOLD + 1).unwrap();
        let proc_path = Path::new("/proc/self/root").join(path.strip_prefix("/").unwrap());
        let src = Source::open(&proc_path).unwrap();
        assert!(src.is_file_backed());
        assert_eq!(src.full_len(), MEM_THRESHOLD + 1);
        drop(src);
        drop(file);
        fs::remove_file(&path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_fd_symlink_to_large_regular_file_is_file_backed() {
        use std::os::unix::io::AsRawFd;
        let path = std::env::temp_dir().join(format!(
            "forensic-source-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let file = File::create(&path).unwrap();
        file.set_len(MEM_THRESHOLD + 1).unwrap();
        let fd_path = format!("/proc/self/fd/{}", file.as_raw_fd());
        let src = Source::open(Path::new(&fd_path)).unwrap();
        assert!(src.is_file_backed());
        assert_eq!(src.full_len(), MEM_THRESHOLD + 1);
        drop(src);
        drop(file);
        fs::remove_file(&path).unwrap();
    }
}
