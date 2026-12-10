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

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

static ACTIVE: AtomicUsize = AtomicUsize::new(0);

struct Active;

impl Active {
    fn new() -> Active {
        ACTIVE.fetch_add(1, Ordering::AcqRel);
        Active
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn threads() -> usize {
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

pub fn nested() -> bool {
    ACTIVE.load(Ordering::Relaxed) > 0
}

pub fn par_map<T, F>(n: usize, f: F) -> Vec<T>
where
    T: Send,
    F: Fn(usize) -> T + Sync,
{
    if n == 0 {
        return Vec::new();
    }
    let workers = if nested() { 1 } else { threads().min(n) };
    if workers <= 1 {
        return (0..n).map(f).collect();
    }
    let _active = Active::new();
    let next = AtomicUsize::new(0);
    let slots: Mutex<Vec<Option<T>>> = Mutex::new((0..n).map(|_| None).collect());
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= n {
                        break;
                    }
                    let value = f(i);
                    let mut guard = slots.lock().unwrap_or_else(|e| e.into_inner());
                    guard[i] = Some(value);
                }
            });
        }
    });
    slots
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
        .into_iter()
        .map(|v| v.expect("par_map slot unfilled"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_order() {
        let out = par_map(100, |i| i * i);
        let want: Vec<usize> = (0..100).map(|i| i * i).collect();
        assert_eq!(out, want);
    }

    #[test]
    fn empty_and_single() {
        assert!(par_map(0, |_| 0u8).is_empty());
        assert_eq!(par_map(1, |i| i + 7), vec![7]);
    }

    #[test]
    fn results_match_closure() {
        let out = par_map(257, |i| (i, i % 13));
        assert_eq!(out.len(), 257);
        for (i, (idx, rem)) in out.iter().enumerate() {
            assert_eq!(*idx, i);
            assert_eq!(*rem, i % 13);
        }
    }

    #[test]
    fn worker_panic_propagates() {
        let result =
            std::panic::catch_unwind(|| par_map(64, |i| if i == 33 { panic!() } else { i }));
        assert!(result.is_err());
    }
}
