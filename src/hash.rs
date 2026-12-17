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

use crate::util::hex;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Algo {
    Crc32,
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

impl Algo {
    pub fn name(self) -> &'static str {
        match self {
            Algo::Crc32 => "crc32",
            Algo::Md5 => "md5",
            Algo::Sha1 => "sha1",
            Algo::Sha256 => "sha256",
            Algo::Sha512 => "sha512",
        }
    }

    pub fn digest_len(self) -> usize {
        match self {
            Algo::Crc32 => 8,
            Algo::Md5 => 32,
            Algo::Sha1 => 40,
            Algo::Sha256 => 64,
            Algo::Sha512 => 128,
        }
    }

    pub fn parse(s: &str) -> Option<Algo> {
        match s.to_ascii_lowercase().as_str() {
            "crc32" | "crc" => Some(Algo::Crc32),
            "md5" => Some(Algo::Md5),
            "sha1" | "sha-1" => Some(Algo::Sha1),
            "sha256" | "sha-256" => Some(Algo::Sha256),
            "sha512" | "sha-512" => Some(Algo::Sha512),
            _ => None,
        }
    }

    pub fn from_digest_len(len: usize) -> Option<Algo> {
        Algo::all().into_iter().find(|a| a.digest_len() == len)
    }

    pub fn default_inspect() -> [Algo; 3] {
        [Algo::Crc32, Algo::Sha1, Algo::Sha256]
    }

    pub fn all() -> [Algo; 5] {
        [
            Algo::Crc32,
            Algo::Md5,
            Algo::Sha1,
            Algo::Sha256,
            Algo::Sha512,
        ]
    }
}

pub enum Hasher {
    Crc32(Crc32),
    Md5(Md5),
    Sha1(Sha1),
    Sha256(Sha256),
    Sha512(Sha512),
}

impl Hasher {
    pub fn new(algo: Algo) -> Hasher {
        match algo {
            Algo::Crc32 => Hasher::Crc32(Crc32::new()),
            Algo::Md5 => Hasher::Md5(Md5::new()),
            Algo::Sha1 => Hasher::Sha1(Sha1::new()),
            Algo::Sha256 => Hasher::Sha256(Sha256::new()),
            Algo::Sha512 => Hasher::Sha512(Sha512::new()),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Crc32(h) => h.update(data),
            Hasher::Md5(h) => h.update(data),
            Hasher::Sha1(h) => h.update(data),
            Hasher::Sha256(h) => h.update(data),
            Hasher::Sha512(h) => h.update(data),
        }
    }

    pub fn finalize(self) -> String {
        match self {
            Hasher::Crc32(h) => hex(&h.finalize().to_be_bytes()),
            Hasher::Md5(h) => hex(&h.finalize()),
            Hasher::Sha1(h) => hex(&h.finalize()),
            Hasher::Sha256(h) => hex(&h.finalize()),
            Hasher::Sha512(h) => hex(&h.finalize()),
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn sha_ni_available() -> bool {
    std::arch::is_x86_feature_detected!("sha")
        && std::arch::is_x86_feature_detected!("ssse3")
        && std::arch::is_x86_feature_detected!("sse4.1")
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
fn sha_ni_available() -> bool {
    false
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn avx2_available() -> bool {
    std::arch::is_x86_feature_detected!("avx2")
}

// ---------------------------------------------------------------- CRC-32

const CRC32_TABLES: [[u32; 256]; 8] = build_crc32_tables();

const fn build_crc32_tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut j = 1;
    while j < 8 {
        let mut i = 0;
        while i < 256 {
            let prev = t[j - 1][i];
            t[j][i] = t[0][(prev & 0xff) as usize] ^ (prev >> 8);
            i += 1;
        }
        j += 1;
    }
    t
}

pub struct Crc32 {
    state: u32,
}

impl Crc32 {
    pub fn new() -> Self {
        Crc32 { state: 0xffff_ffff }
    }

    pub fn update(&mut self, data: &[u8]) {
        let mut c = self.state;
        let mut it = data.chunks_exact(8);
        for b in &mut it {
            let one = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) ^ c;
            c = CRC32_TABLES[7][(one & 0xff) as usize]
                ^ CRC32_TABLES[6][((one >> 8) & 0xff) as usize]
                ^ CRC32_TABLES[5][((one >> 16) & 0xff) as usize]
                ^ CRC32_TABLES[4][(one >> 24) as usize]
                ^ CRC32_TABLES[3][b[4] as usize]
                ^ CRC32_TABLES[2][b[5] as usize]
                ^ CRC32_TABLES[1][b[6] as usize]
                ^ CRC32_TABLES[0][b[7] as usize];
        }
        for &b in it.remainder() {
            c = CRC32_TABLES[0][((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
        }
        self.state = c;
    }

    pub fn finalize(self) -> u32 {
        self.state ^ 0xffff_ffff
    }
}

#[cfg(test)]
fn crc32_bitwise(data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    c ^ 0xffff_ffff
}

// ---------------------------------------------------------------- MD5

const MD5_K: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

pub struct Md5 {
    state: [u32; 4],
    buf: [u8; 64],
    buf_len: usize,
    len: u64,
}

impl Md5 {
    pub fn new() -> Self {
        Md5 {
            state: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            buf: [0; 64],
            buf_len: 0,
            len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        let n = data.len() / 64 * 64;
        if n > 0 {
            for block in data[..n].chunks_exact(64) {
                self.compress(block.try_into().unwrap());
            }
            data = &data[n..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }

        macro_rules! f {
            ($x:expr, $y:expr, $z:expr) => {
                ($x & $y) | (!$x & $z)
            };
        }
        macro_rules! g {
            ($x:expr, $y:expr, $z:expr) => {
                ($x & $z) | ($y & !$z)
            };
        }
        macro_rules! h {
            ($x:expr, $y:expr, $z:expr) => {
                $x ^ $y ^ $z
            };
        }
        macro_rules! i {
            ($x:expr, $y:expr, $z:expr) => {
                $y ^ ($x | !$z)
            };
        }
        macro_rules! step {
            ($f:ident, $a:ident, $b:ident, $c:ident, $d:ident, $m:expr, $k:expr, $s:expr) => {{
                $a = $a
                    .wrapping_add($f!($b, $c, $d))
                    .wrapping_add($k)
                    .wrapping_add($m)
                    .rotate_left($s)
                    .wrapping_add($b);
            }};
        }
        macro_rules! ff4 {
            ($a:ident, $b:ident, $c:ident, $d:ident, $m0:expr, $m1:expr, $m2:expr, $m3:expr, $k:expr) => {{
                step!(f, $a, $b, $c, $d, $m0, MD5_K[$k], 7);
                step!(f, $d, $a, $b, $c, $m1, MD5_K[$k + 1], 12);
                step!(f, $c, $d, $a, $b, $m2, MD5_K[$k + 2], 17);
                step!(f, $b, $c, $d, $a, $m3, MD5_K[$k + 3], 22);
            }};
        }
        macro_rules! gg4 {
            ($a:ident, $b:ident, $c:ident, $d:ident, $m0:expr, $m1:expr, $m2:expr, $m3:expr, $k:expr) => {{
                step!(g, $a, $b, $c, $d, $m0, MD5_K[$k], 5);
                step!(g, $d, $a, $b, $c, $m1, MD5_K[$k + 1], 9);
                step!(g, $c, $d, $a, $b, $m2, MD5_K[$k + 2], 14);
                step!(g, $b, $c, $d, $a, $m3, MD5_K[$k + 3], 20);
            }};
        }
        macro_rules! hh4 {
            ($a:ident, $b:ident, $c:ident, $d:ident, $m0:expr, $m1:expr, $m2:expr, $m3:expr, $k:expr) => {{
                step!(h, $a, $b, $c, $d, $m0, MD5_K[$k], 4);
                step!(h, $d, $a, $b, $c, $m1, MD5_K[$k + 1], 11);
                step!(h, $c, $d, $a, $b, $m2, MD5_K[$k + 2], 16);
                step!(h, $b, $c, $d, $a, $m3, MD5_K[$k + 3], 23);
            }};
        }
        macro_rules! ii4 {
            ($a:ident, $b:ident, $c:ident, $d:ident, $m0:expr, $m1:expr, $m2:expr, $m3:expr, $k:expr) => {{
                step!(i, $a, $b, $c, $d, $m0, MD5_K[$k], 6);
                step!(i, $d, $a, $b, $c, $m1, MD5_K[$k + 1], 10);
                step!(i, $c, $d, $a, $b, $m2, MD5_K[$k + 2], 15);
                step!(i, $b, $c, $d, $a, $m3, MD5_K[$k + 3], 21);
            }};
        }

        let (mut a, mut b, mut c, mut d) =
            (self.state[0], self.state[1], self.state[2], self.state[3]);

        ff4!(a, b, c, d, m[0], m[1], m[2], m[3], 0);
        ff4!(a, b, c, d, m[4], m[5], m[6], m[7], 4);
        ff4!(a, b, c, d, m[8], m[9], m[10], m[11], 8);
        ff4!(a, b, c, d, m[12], m[13], m[14], m[15], 12);
        gg4!(a, b, c, d, m[1], m[6], m[11], m[0], 16);
        gg4!(a, b, c, d, m[5], m[10], m[15], m[4], 20);
        gg4!(a, b, c, d, m[9], m[14], m[3], m[8], 24);
        gg4!(a, b, c, d, m[13], m[2], m[7], m[12], 28);
        hh4!(a, b, c, d, m[5], m[8], m[11], m[14], 32);
        hh4!(a, b, c, d, m[1], m[4], m[7], m[10], 36);
        hh4!(a, b, c, d, m[13], m[0], m[3], m[6], 40);
        hh4!(a, b, c, d, m[9], m[12], m[15], m[2], 44);
        ii4!(a, b, c, d, m[0], m[7], m[14], m[5], 48);
        ii4!(a, b, c, d, m[12], m[3], m[10], m[1], 52);
        ii4!(a, b, c, d, m[8], m[15], m[6], m[13], 56);
        ii4!(a, b, c, d, m[4], m[11], m[2], m[9], 60);

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }

    pub fn finalize(mut self) -> [u8; 16] {
        let bit_len = self.len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        self.update(&bit_len.to_le_bytes());
        let mut out = [0u8; 16];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

// ---------------------------------------------------------------- SHA-1

pub struct Sha1 {
    state: [u32; 5],
    buf: [u8; 64],
    buf_len: usize,
    len: u64,
}

impl Sha1 {
    pub fn new() -> Self {
        Sha1 {
            state: [
                0x6745_2301,
                0xefcd_ab89,
                0x98ba_dcfe,
                0x1032_5476,
                0xc3d2_e1f0,
            ],
            buf: [0; 64],
            buf_len: 0,
            len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                sha1_blocks(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        let n = data.len() / 64 * 64;
        if n > 0 {
            sha1_blocks(&mut self.state, &data[..n]);
            data = &data[n..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        self.update(&bit_len.to_be_bytes());
        let mut out = [0u8; 20];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

fn sha1_blocks(state: &mut [u32; 5], data: &[u8]) {
    #[cfg(target_arch = "x86_64")]
    {
        if sha_ni_available() {
            unsafe { ni::sha1_blocks(state, data) };
            return;
        }
    }
    sha1_blocks_scalar(state, data);
}

fn sha1_blocks_scalar(state: &mut [u32; 5], data: &[u8]) {
    for block in data.chunks_exact(64) {
        sha1_compress(state, block.try_into().unwrap());
    }
}

fn sha1_compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for (i, wi) in w.iter_mut().take(16).enumerate() {
        *wi = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let (mut a, mut b, mut c, mut d, mut e) = (state[0], state[1], state[2], state[3], state[4]);

    macro_rules! round {
        ($wi:expr, $f:expr, $k:expr) => {{
            let t = a
                .rotate_left(5)
                .wrapping_add($f)
                .wrapping_add(e)
                .wrapping_add($k)
                .wrapping_add($wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }};
    }
    macro_rules! rounds5 {
        ($i:expr, $kind:ident, $k:expr) => {{
            let i = $i;
            macro_rules! f {
                (ch, $b:expr, $c:expr, $d:expr) => {
                    ($b & $c) | (!$b & $d)
                };
                (parity, $b:expr, $c:expr, $d:expr) => {
                    $b ^ $c ^ $d
                };
                (maj, $b:expr, $c:expr, $d:expr) => {
                    ($b & $c) | ($b & $d) | ($c & $d)
                };
            }
            round!(w[i], f!($kind, b, c, d), $k);
            round!(w[i + 1], f!($kind, b, c, d), $k);
            round!(w[i + 2], f!($kind, b, c, d), $k);
            round!(w[i + 3], f!($kind, b, c, d), $k);
            round!(w[i + 4], f!($kind, b, c, d), $k);
        }};
    }

    let mut i = 0;
    while i < 20 {
        rounds5!(i, ch, 0x5a82_7999);
        i += 5;
    }
    while i < 40 {
        rounds5!(i, parity, 0x6ed9_eba1);
        i += 5;
    }
    while i < 60 {
        rounds5!(i, maj, 0x8f1b_bcdc);
        i += 5;
    }
    while i < 80 {
        rounds5!(i, parity, 0xca62_c1d6);
        i += 5;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

// ---------------------------------------------------------------- SHA-256

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

#[inline(always)]
fn ch32(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}

#[inline(always)]
fn maj32(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}

#[inline(always)]
fn big_sigma0_256(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

#[inline(always)]
fn big_sigma1_256(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

fn sha256_schedule16(w: &mut [u32; 16]) {
    for i in 0..16 {
        let x = w[(i + 1) & 15];
        let y = w[(i + 14) & 15];
        let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        w[i] = w[i]
            .wrapping_add(s0)
            .wrapping_add(w[(i + 9) & 15])
            .wrapping_add(s1);
    }
}

pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    len: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                sha256_blocks(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        let n = data.len() / 64 * 64;
        if n > 0 {
            sha256_blocks(&mut self.state, &data[..n]);
            data = &data[n..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        self.update(&bit_len.to_be_bytes());
        let mut out = [0u8; 32];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

fn sha256_blocks(state: &mut [u32; 8], data: &[u8]) {
    #[cfg(target_arch = "x86_64")]
    {
        if sha_ni_available() {
            unsafe { ni::sha256_blocks(state, data) };
            return;
        }
    }
    sha256_blocks_scalar(state, data);
}

fn sha256_blocks_scalar(state: &mut [u32; 8], data: &[u8]) {
    for block in data.chunks_exact(64) {
        sha256_compress(state, block.try_into().unwrap());
    }
}

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 16];
    for (i, wi) in w.iter_mut().enumerate() {
        *wi = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }

    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
        state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
    );

    macro_rules! round {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $k:expr, $wi:expr) => {{
            let t1 = $h
                .wrapping_add(big_sigma1_256($e))
                .wrapping_add(ch32($e, $f, $g))
                .wrapping_add($k)
                .wrapping_add($wi);
            let t2 = big_sigma0_256($a).wrapping_add(maj32($a, $b, $c));
            $d = $d.wrapping_add(t1);
            $h = t1.wrapping_add(t2);
        }};
    }
    macro_rules! group {
        ($base:expr) => {{
            round!(a, b, c, d, e, f, g, h, SHA256_K[$base + 0], w[0]);
            round!(h, a, b, c, d, e, f, g, SHA256_K[$base + 1], w[1]);
            round!(g, h, a, b, c, d, e, f, SHA256_K[$base + 2], w[2]);
            round!(f, g, h, a, b, c, d, e, SHA256_K[$base + 3], w[3]);
            round!(e, f, g, h, a, b, c, d, SHA256_K[$base + 4], w[4]);
            round!(d, e, f, g, h, a, b, c, SHA256_K[$base + 5], w[5]);
            round!(c, d, e, f, g, h, a, b, SHA256_K[$base + 6], w[6]);
            round!(b, c, d, e, f, g, h, a, SHA256_K[$base + 7], w[7]);
            round!(a, b, c, d, e, f, g, h, SHA256_K[$base + 8], w[8]);
            round!(h, a, b, c, d, e, f, g, SHA256_K[$base + 9], w[9]);
            round!(g, h, a, b, c, d, e, f, SHA256_K[$base + 10], w[10]);
            round!(f, g, h, a, b, c, d, e, SHA256_K[$base + 11], w[11]);
            round!(e, f, g, h, a, b, c, d, SHA256_K[$base + 12], w[12]);
            round!(d, e, f, g, h, a, b, c, SHA256_K[$base + 13], w[13]);
            round!(c, d, e, f, g, h, a, b, SHA256_K[$base + 14], w[14]);
            round!(b, c, d, e, f, g, h, a, SHA256_K[$base + 15], w[15]);
        }};
    }

    group!(0);
    sha256_schedule16(&mut w);
    group!(16);
    sha256_schedule16(&mut w);
    group!(32);
    sha256_schedule16(&mut w);
    group!(48);

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

// ---------------------------------------------------------------- SHA-512

pub fn oneshot(algo: Algo, data: &[u8]) -> String {
    let mut h = Hasher::new(algo);
    h.update(data);
    h.finalize()
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut c = Crc32::new();
    c.update(data);
    c.finalize()
}

const SHA512_K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

#[inline(always)]
fn ch64(x: u64, y: u64, z: u64) -> u64 {
    (x & y) ^ (!x & z)
}

#[inline(always)]
fn maj64(x: u64, y: u64, z: u64) -> u64 {
    (x & y) ^ (x & z) ^ (y & z)
}

#[inline(always)]
fn big_sigma0_512(x: u64) -> u64 {
    x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
}

#[inline(always)]
fn big_sigma1_512(x: u64) -> u64 {
    x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
}

fn sha512_schedule16(w: &mut [u64; 16]) {
    for i in 0..16 {
        let x = w[(i + 1) & 15];
        let y = w[(i + 14) & 15];
        let s0 = x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7);
        let s1 = y.rotate_right(19) ^ y.rotate_right(61) ^ (y >> 6);
        w[i] = w[i]
            .wrapping_add(s0)
            .wrapping_add(w[(i + 9) & 15])
            .wrapping_add(s1);
    }
}

pub struct Sha512 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    len: u128,
}

impl Sha512 {
    pub fn new() -> Self {
        Sha512 {
            state: [
                0x6a09_e667_f3bc_c908,
                0xbb67_ae85_84ca_a73b,
                0x3c6e_f372_fe94_f82b,
                0xa54f_f53a_5f1d_36f1,
                0x510e_527f_ade6_82d1,
                0x9b05_688c_2b3e_6c1f,
                0x1f83_d9ab_fb41_bd6b,
                0x5be0_cd19_137e_2179,
            ],
            buf: [0; 128],
            buf_len: 0,
            len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u128);
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 128 {
                let block = self.buf;
                sha512_compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        let n = data.len() / 128 * 128;
        if n > 0 {
            sha512_blocks(&mut self.state, &data[..n]);
            data = &data[n..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 64] {
        let bit_len = self.len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 112 {
            self.update(&[0]);
        }
        self.update(&bit_len.to_be_bytes());
        let mut out = [0u8; 64];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

fn sha512_blocks(state: &mut [u64; 8], data: &[u8]) {
    #[cfg(target_arch = "x86_64")]
    {
        if avx2_available() {
            unsafe { ni::sha512_blocks(state, data) };
            return;
        }
    }
    for block in data.chunks_exact(128) {
        sha512_compress(state, block.try_into().unwrap());
    }
}

fn sha512_compress(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 16];
    for (i, wi) in w.iter_mut().enumerate() {
        *wi = u64::from_be_bytes([
            block[i * 8],
            block[i * 8 + 1],
            block[i * 8 + 2],
            block[i * 8 + 3],
            block[i * 8 + 4],
            block[i * 8 + 5],
            block[i * 8 + 6],
            block[i * 8 + 7],
        ]);
    }

    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
        state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
    );

    macro_rules! round {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $k:expr, $wi:expr) => {{
            let t1 = $h
                .wrapping_add(big_sigma1_512($e))
                .wrapping_add(ch64($e, $f, $g))
                .wrapping_add($k)
                .wrapping_add($wi);
            let t2 = big_sigma0_512($a).wrapping_add(maj64($a, $b, $c));
            $d = $d.wrapping_add(t1);
            $h = t1.wrapping_add(t2);
        }};
    }
    macro_rules! group {
        ($base:expr) => {{
            round!(a, b, c, d, e, f, g, h, SHA512_K[$base + 0], w[0]);
            round!(h, a, b, c, d, e, f, g, SHA512_K[$base + 1], w[1]);
            round!(g, h, a, b, c, d, e, f, SHA512_K[$base + 2], w[2]);
            round!(f, g, h, a, b, c, d, e, SHA512_K[$base + 3], w[3]);
            round!(e, f, g, h, a, b, c, d, SHA512_K[$base + 4], w[4]);
            round!(d, e, f, g, h, a, b, c, SHA512_K[$base + 5], w[5]);
            round!(c, d, e, f, g, h, a, b, SHA512_K[$base + 6], w[6]);
            round!(b, c, d, e, f, g, h, a, SHA512_K[$base + 7], w[7]);
            round!(a, b, c, d, e, f, g, h, SHA512_K[$base + 8], w[8]);
            round!(h, a, b, c, d, e, f, g, SHA512_K[$base + 9], w[9]);
            round!(g, h, a, b, c, d, e, f, SHA512_K[$base + 10], w[10]);
            round!(f, g, h, a, b, c, d, e, SHA512_K[$base + 11], w[11]);
            round!(e, f, g, h, a, b, c, d, SHA512_K[$base + 12], w[12]);
            round!(d, e, f, g, h, a, b, c, SHA512_K[$base + 13], w[13]);
            round!(c, d, e, f, g, h, a, b, SHA512_K[$base + 14], w[14]);
            round!(b, c, d, e, f, g, h, a, SHA512_K[$base + 15], w[15]);
        }};
    }

    group!(0);
    sha512_schedule16(&mut w);
    group!(16);
    sha512_schedule16(&mut w);
    group!(32);
    sha512_schedule16(&mut w);
    group!(48);
    sha512_schedule16(&mut w);
    group!(64);

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

// ---------------------------------------------------------------- x86 SHA extensions

#[cfg(target_arch = "x86_64")]
mod ni {
    #![allow(unsafe_op_in_unsafe_fn)]
    use std::arch::x86_64::*;

    use super::SHA256_K;

    const K32X4: [[u32; 4]; 16] = build_k32x4();

    const fn build_k32x4() -> [[u32; 4]; 16] {
        let mut out = [[0u32; 4]; 16];
        let mut i = 0;
        while i < 16 {
            out[i] = [
                SHA256_K[i * 4 + 3],
                SHA256_K[i * 4 + 2],
                SHA256_K[i * 4 + 1],
                SHA256_K[i * 4],
            ];
            i += 1;
        }
        out
    }

    #[inline(always)]
    unsafe fn schedule(v0: __m128i, v1: __m128i, v2: __m128i, v3: __m128i) -> __m128i {
        let t1 = _mm_sha256msg1_epu32(v0, v1);
        let t2 = _mm_alignr_epi8(v3, v2, 4);
        let t3 = _mm_add_epi32(t1, t2);
        _mm_sha256msg2_epu32(t3, v3)
    }

    macro_rules! rounds4 {
        ($abef:ident, $cdgh:ident, $rest:expr, $i:expr) => {{
            let k = K32X4[$i];
            let kv = _mm_set_epi32(k[0] as i32, k[1] as i32, k[2] as i32, k[3] as i32);
            let t1 = _mm_add_epi32($rest, kv);
            $cdgh = _mm_sha256rnds2_epu32($cdgh, $abef, t1);
            let t2 = _mm_shuffle_epi32(t1, 0x0E);
            $abef = _mm_sha256rnds2_epu32($abef, $cdgh, t2);
        }};
    }

    macro_rules! schedule_rounds4 {
        ($abef:ident, $cdgh:ident, $w0:expr, $w1:expr, $w2:expr, $w3:expr, $w4:expr, $i:expr) => {{
            $w4 = schedule($w0, $w1, $w2, $w3);
            rounds4!($abef, $cdgh, $w4, $i);
        }};
    }

    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    pub(super) unsafe fn sha256_blocks(state: &mut [u32; 8], blocks: &[u8]) {
        let mask: __m128i = _mm_set_epi64x(
            0x0C0D_0E0F_0809_0A0Bu64 as i64,
            0x0405_0607_0001_0203u64 as i64,
        );

        let state_ptr = state.as_ptr() as *const __m128i;
        let dcba = _mm_loadu_si128(state_ptr);
        let efgh = _mm_loadu_si128(state_ptr.add(1));

        let cdab = _mm_shuffle_epi32(dcba, 0xB1);
        let efgh = _mm_shuffle_epi32(efgh, 0x1B);
        let mut abef = _mm_alignr_epi8(cdab, efgh, 8);
        let mut cdgh = _mm_blend_epi16(efgh, cdab, 0xF0);

        for off in (0..blocks.len()).step_by(64) {
            let abef_save = abef;
            let cdgh_save = cdgh;

            let data_ptr = blocks.as_ptr().add(off) as *const __m128i;
            let mut w0 = _mm_shuffle_epi8(_mm_loadu_si128(data_ptr), mask);
            let mut w1 = _mm_shuffle_epi8(_mm_loadu_si128(data_ptr.add(1)), mask);
            let mut w2 = _mm_shuffle_epi8(_mm_loadu_si128(data_ptr.add(2)), mask);
            let mut w3 = _mm_shuffle_epi8(_mm_loadu_si128(data_ptr.add(3)), mask);
            let mut w4;

            rounds4!(abef, cdgh, w0, 0);
            rounds4!(abef, cdgh, w1, 1);
            rounds4!(abef, cdgh, w2, 2);
            rounds4!(abef, cdgh, w3, 3);
            schedule_rounds4!(abef, cdgh, w0, w1, w2, w3, w4, 4);
            schedule_rounds4!(abef, cdgh, w1, w2, w3, w4, w0, 5);
            schedule_rounds4!(abef, cdgh, w2, w3, w4, w0, w1, 6);
            schedule_rounds4!(abef, cdgh, w3, w4, w0, w1, w2, 7);
            schedule_rounds4!(abef, cdgh, w4, w0, w1, w2, w3, 8);
            schedule_rounds4!(abef, cdgh, w0, w1, w2, w3, w4, 9);
            schedule_rounds4!(abef, cdgh, w1, w2, w3, w4, w0, 10);
            schedule_rounds4!(abef, cdgh, w2, w3, w4, w0, w1, 11);
            schedule_rounds4!(abef, cdgh, w3, w4, w0, w1, w2, 12);
            schedule_rounds4!(abef, cdgh, w4, w0, w1, w2, w3, 13);
            schedule_rounds4!(abef, cdgh, w0, w1, w2, w3, w4, 14);
            schedule_rounds4!(abef, cdgh, w1, w2, w3, w4, w0, 15);

            abef = _mm_add_epi32(abef, abef_save);
            cdgh = _mm_add_epi32(cdgh, cdgh_save);
        }

        let feba = _mm_shuffle_epi32(abef, 0x1B);
        let dchg = _mm_shuffle_epi32(cdgh, 0xB1);
        let dcba = _mm_blend_epi16(feba, dchg, 0xF0);
        let hgef = _mm_alignr_epi8(dchg, feba, 8);

        let state_ptr = state.as_mut_ptr() as *mut __m128i;
        _mm_storeu_si128(state_ptr, dcba);
        _mm_storeu_si128(state_ptr.add(1), hgef);
    }

    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    pub(super) unsafe fn sha1_blocks(state: &mut [u32; 5], data: &[u8]) {
        let mask: __m128i = _mm_set_epi64x(
            0x0001_0203_0405_0607u64 as i64,
            0x0809_0a0b_0c0d_0e0fu64 as i64,
        );

        let mut abcd = _mm_loadu_si128(state.as_ptr() as *const __m128i);
        let mut e0 = _mm_set_epi32(state[4] as i32, 0, 0, 0);
        abcd = _mm_shuffle_epi32(abcd, 0x1B);

        let mut off = 0usize;
        while off + 64 <= data.len() {
            let abcd_save = abcd;
            let e0_save = e0;
            let p = data.as_ptr().add(off);
            let mut msg0 = _mm_shuffle_epi8(_mm_loadu_si128(p as *const __m128i), mask);
            let mut msg1 = _mm_shuffle_epi8(_mm_loadu_si128(p.add(16) as *const __m128i), mask);
            let mut msg2 = _mm_shuffle_epi8(_mm_loadu_si128(p.add(32) as *const __m128i), mask);
            let mut msg3 = _mm_shuffle_epi8(_mm_loadu_si128(p.add(48) as *const __m128i), mask);
            let mut e1;

            e0 = _mm_add_epi32(e0, msg0);
            e1 = abcd;
            abcd = _mm_sha1rnds4_epu32(abcd, e0, 0);

            e1 = _mm_sha1nexte_epu32(e1, msg1);
            e0 = abcd;
            abcd = _mm_sha1rnds4_epu32(abcd, e1, 0);
            msg0 = _mm_sha1msg1_epu32(msg0, msg1);

            e0 = _mm_sha1nexte_epu32(e0, msg2);
            e1 = abcd;
            abcd = _mm_sha1rnds4_epu32(abcd, e0, 0);
            msg1 = _mm_sha1msg1_epu32(msg1, msg2);
            msg0 = _mm_xor_si128(msg0, msg2);

            e1 = _mm_sha1nexte_epu32(e1, msg3);
            e0 = abcd;
            msg0 = _mm_sha1msg2_epu32(msg0, msg3);
            abcd = _mm_sha1rnds4_epu32(abcd, e1, 0);
            msg2 = _mm_sha1msg1_epu32(msg2, msg3);
            msg1 = _mm_xor_si128(msg1, msg3);

            e0 = _mm_sha1nexte_epu32(e0, msg0);
            e1 = abcd;
            msg1 = _mm_sha1msg2_epu32(msg1, msg0);
            abcd = _mm_sha1rnds4_epu32(abcd, e0, 0);
            msg3 = _mm_sha1msg1_epu32(msg3, msg0);
            msg2 = _mm_xor_si128(msg2, msg0);

            e1 = _mm_sha1nexte_epu32(e1, msg1);
            e0 = abcd;
            msg2 = _mm_sha1msg2_epu32(msg2, msg1);
            abcd = _mm_sha1rnds4_epu32(abcd, e1, 1);
            msg0 = _mm_sha1msg1_epu32(msg0, msg1);
            msg3 = _mm_xor_si128(msg3, msg1);

            e0 = _mm_sha1nexte_epu32(e0, msg2);
            e1 = abcd;
            msg3 = _mm_sha1msg2_epu32(msg3, msg2);
            abcd = _mm_sha1rnds4_epu32(abcd, e0, 1);
            msg1 = _mm_sha1msg1_epu32(msg1, msg2);
            msg0 = _mm_xor_si128(msg0, msg2);

            e1 = _mm_sha1nexte_epu32(e1, msg3);
            e0 = abcd;
            msg0 = _mm_sha1msg2_epu32(msg0, msg3);
            abcd = _mm_sha1rnds4_epu32(abcd, e1, 1);
            msg2 = _mm_sha1msg1_epu32(msg2, msg3);
            msg1 = _mm_xor_si128(msg1, msg3);

            e0 = _mm_sha1nexte_epu32(e0, msg0);
            e1 = abcd;
            msg1 = _mm_sha1msg2_epu32(msg1, msg0);
            abcd = _mm_sha1rnds4_epu32(abcd, e0, 1);
            msg3 = _mm_sha1msg1_epu32(msg3, msg0);
            msg2 = _mm_xor_si128(msg2, msg0);

            e1 = _mm_sha1nexte_epu32(e1, msg1);
            e0 = abcd;
            msg2 = _mm_sha1msg2_epu32(msg2, msg1);
            abcd = _mm_sha1rnds4_epu32(abcd, e1, 1);
            msg0 = _mm_sha1msg1_epu32(msg0, msg1);
            msg3 = _mm_xor_si128(msg3, msg1);

            e0 = _mm_sha1nexte_epu32(e0, msg2);
            e1 = abcd;
            msg3 = _mm_sha1msg2_epu32(msg3, msg2);
            abcd = _mm_sha1rnds4_epu32(abcd, e0, 2);
            msg1 = _mm_sha1msg1_epu32(msg1, msg2);
            msg0 = _mm_xor_si128(msg0, msg2);

            e1 = _mm_sha1nexte_epu32(e1, msg3);
            e0 = abcd;
            msg0 = _mm_sha1msg2_epu32(msg0, msg3);
            abcd = _mm_sha1rnds4_epu32(abcd, e1, 2);
            msg2 = _mm_sha1msg1_epu32(msg2, msg3);
            msg1 = _mm_xor_si128(msg1, msg3);

            e0 = _mm_sha1nexte_epu32(e0, msg0);
            e1 = abcd;
            msg1 = _mm_sha1msg2_epu32(msg1, msg0);
            abcd = _mm_sha1rnds4_epu32(abcd, e0, 2);
            msg3 = _mm_sha1msg1_epu32(msg3, msg0);
            msg2 = _mm_xor_si128(msg2, msg0);

            e1 = _mm_sha1nexte_epu32(e1, msg1);
            e0 = abcd;
            msg2 = _mm_sha1msg2_epu32(msg2, msg1);
            abcd = _mm_sha1rnds4_epu32(abcd, e1, 2);
            msg0 = _mm_sha1msg1_epu32(msg0, msg1);
            msg3 = _mm_xor_si128(msg3, msg1);

            e0 = _mm_sha1nexte_epu32(e0, msg2);
            e1 = abcd;
            msg3 = _mm_sha1msg2_epu32(msg3, msg2);
            abcd = _mm_sha1rnds4_epu32(abcd, e0, 2);
            msg1 = _mm_sha1msg1_epu32(msg1, msg2);
            msg0 = _mm_xor_si128(msg0, msg2);

            e1 = _mm_sha1nexte_epu32(e1, msg3);
            e0 = abcd;
            msg0 = _mm_sha1msg2_epu32(msg0, msg3);
            abcd = _mm_sha1rnds4_epu32(abcd, e1, 3);
            msg2 = _mm_sha1msg1_epu32(msg2, msg3);
            msg1 = _mm_xor_si128(msg1, msg3);

            e0 = _mm_sha1nexte_epu32(e0, msg0);
            e1 = abcd;
            msg1 = _mm_sha1msg2_epu32(msg1, msg0);
            abcd = _mm_sha1rnds4_epu32(abcd, e0, 3);
            msg3 = _mm_sha1msg1_epu32(msg3, msg0);
            msg2 = _mm_xor_si128(msg2, msg0);

            e1 = _mm_sha1nexte_epu32(e1, msg1);
            e0 = abcd;
            msg2 = _mm_sha1msg2_epu32(msg2, msg1);
            abcd = _mm_sha1rnds4_epu32(abcd, e1, 3);
            msg3 = _mm_xor_si128(msg3, msg1);

            e0 = _mm_sha1nexte_epu32(e0, msg2);
            e1 = abcd;
            msg3 = _mm_sha1msg2_epu32(msg3, msg2);
            abcd = _mm_sha1rnds4_epu32(abcd, e0, 3);

            e1 = _mm_sha1nexte_epu32(e1, msg3);
            e0 = abcd;
            abcd = _mm_sha1rnds4_epu32(abcd, e1, 3);

            e0 = _mm_sha1nexte_epu32(e0, e0_save);
            abcd = _mm_add_epi32(abcd, abcd_save);

            off += 64;
        }

        abcd = _mm_shuffle_epi32(abcd, 0x1B);
        _mm_storeu_si128(state.as_mut_ptr() as *mut __m128i, abcd);
        state[4] = _mm_extract_epi32::<3>(e0) as u32;
    }

    // SHA-512 AVX2 backend adapted from the RustCrypto `sha2` crate
    // (sha512/x86.rs, MIT/Apache-2.0), itself derived from Intel's
    // public-domain SHA-512 AVX2 implementation.

    use super::SHA512_K;

    type State512 = [u64; 8];
    type MsgSchedule = [__m128i; 8];
    type RoundStates = [__m128i; 40];

    #[inline(always)]
    unsafe fn load_data_avx(x: &mut [__m128i; 8], ms: &mut MsgSchedule, data: *const __m128i) {
        let mask = _mm_setr_epi32(0x0405_0607, 0x0001_0203, 0x0c0d_0e0f, 0x0809_0a0b);
        macro_rules! unrolled {
            ($($i:literal),*) => {$(
                x[$i] = _mm_loadu_si128(data.add($i));
                x[$i] = _mm_shuffle_epi8(x[$i], mask);
                let y = _mm_add_epi64(
                    x[$i],
                    _mm_loadu_si128(SHA512_K.as_ptr().add(2 * $i) as *const __m128i),
                );
                ms[$i] = y;
            )*};
        }
        unrolled!(0, 1, 2, 3, 4, 5, 6, 7);
    }

    #[inline(always)]
    unsafe fn load_data_avx2(
        x: &mut [__m256i; 8],
        ms: &mut MsgSchedule,
        t2: &mut RoundStates,
        data: *const __m128i,
    ) {
        let mask = _mm256_set_epi64x(
            0x0809_0A0B_0C0D_0E0F_i64,
            0x0001_0203_0405_0607_i64,
            0x0809_0A0B_0C0D_0E0F_i64,
            0x0001_0203_0405_0607_i64,
        );
        macro_rules! unrolled {
            ($($i:literal),*) => {$(
                x[$i] = _mm256_insertf128_si256(x[$i], _mm_loadu_si128(data.add(8 + $i)), 1);
                x[$i] = _mm256_insertf128_si256(x[$i], _mm_loadu_si128(data.add($i)), 0);
                x[$i] = _mm256_shuffle_epi8(x[$i], mask);
                let t = _mm_loadu_si128(SHA512_K.as_ptr().add($i * 2) as *const __m128i);
                let y = _mm256_add_epi64(x[$i], _mm256_set_m128i(t, t));
                ms[$i] = _mm256_extracti128_si256(y, 0);
                t2[$i] = _mm256_extracti128_si256(y, 1);
            )*};
        }
        unrolled!(0, 1, 2, 3, 4, 5, 6, 7);
    }

    #[inline(always)]
    unsafe fn rounds_0_63_avx(
        current_state: &mut State512,
        x: &mut [__m128i; 8],
        ms: &mut MsgSchedule,
    ) {
        let mut k64_idx: usize = 16;
        for _ in 0..4 {
            for j in 0..8 {
                let k64 = _mm_loadu_si128(SHA512_K.as_ptr().add(k64_idx) as *const __m128i);
                let y = sha512_update_x_avx(x, k64);
                let words = cast_ms(ms);
                sha_round(current_state, words[2 * j]);
                sha_round(current_state, words[2 * j + 1]);
                ms[j] = y;
                k64_idx += 2;
            }
        }
    }

    #[inline(always)]
    unsafe fn rounds_0_63_avx2(
        current_state: &mut State512,
        x: &mut [__m256i; 8],
        ms: &mut MsgSchedule,
        t2: &mut RoundStates,
    ) {
        let mut k64_idx: usize = 16;
        for i in 1..5 {
            for j in 0..8 {
                let t = _mm_loadu_si128(SHA512_K.as_ptr().add(k64_idx) as *const __m128i);
                let y = sha512_update_x_avx2(x, _mm256_set_m128i(t, t));
                let words = cast_ms(ms);
                sha_round(current_state, words[2 * j]);
                sha_round(current_state, words[2 * j + 1]);
                ms[j] = _mm256_extracti128_si256(y, 0);
                t2[8 * i + j] = _mm256_extracti128_si256(y, 1);
                k64_idx += 2;
            }
        }
    }

    #[inline(always)]
    fn rounds_64_79(current_state: &mut State512, ms: &MsgSchedule) {
        let words = cast_ms(ms);
        for i in 64..80 {
            sha_round(current_state, words[i & 0xf]);
        }
    }

    #[inline(always)]
    fn process_second_block(current_state: &mut State512, t2: &RoundStates) {
        for &w in cast_rs(t2).iter() {
            sha_round(current_state, w);
        }
    }

    #[inline(always)]
    fn sha_round(s: &mut State512, x: u64) {
        macro_rules! big_sigma0 {
            ($a:expr) => {
                $a.rotate_right(28) ^ $a.rotate_right(34) ^ $a.rotate_right(39)
            };
        }
        macro_rules! big_sigma1 {
            ($a:expr) => {
                $a.rotate_right(14) ^ $a.rotate_right(18) ^ $a.rotate_right(41)
            };
        }
        macro_rules! choose {
            ($a:expr, $b:expr, $c:expr) => {
                $c ^ ($a & ($b ^ $c))
            };
        }
        macro_rules! majority {
            ($a:expr, $b:expr, $c:expr) => {
                ($a & $b) ^ ($a & $c) ^ ($b & $c)
            };
        }
        macro_rules! rotate_state {
            ($s:ident) => {{
                let tmp = $s[7];
                $s[7] = $s[6];
                $s[6] = $s[5];
                $s[5] = $s[4];
                $s[4] = $s[3];
                $s[3] = $s[2];
                $s[2] = $s[1];
                $s[1] = $s[0];
                $s[0] = tmp;
            }};
        }

        let t = x
            .wrapping_add(s[7])
            .wrapping_add(big_sigma1!(s[4]))
            .wrapping_add(choose!(s[4], s[5], s[6]));
        s[7] = t
            .wrapping_add(big_sigma0!(s[0]))
            .wrapping_add(majority!(s[0], s[1], s[2]));
        s[3] = s[3].wrapping_add(t);
        rotate_state!(s);
    }

    #[inline(always)]
    fn accumulate_state(dst: &mut State512, src: &State512) {
        for i in 0..8 {
            dst[i] = dst[i].wrapping_add(src[i]);
        }
    }

    macro_rules! fn_sha512_update_x {
        ($name:ident, $ty:ident, {
            ADD64 = $ADD64:ident,
            ALIGNR8 = $ALIGNR8:ident,
            SRL64 = $SRL64:ident,
            SLL64 = $SLL64:ident,
            XOR = $XOR:ident,
        }) => {
            unsafe fn $name(x: &mut [$ty; 8], k64: $ty) -> $ty {
                let mut t0 = $ALIGNR8(x[1], x[0], 8);
                let mut t3 = $ALIGNR8(x[5], x[4], 8);
                let mut t2 = $SRL64(t0, 1);
                x[0] = $ADD64(x[0], t3);
                t3 = $SRL64(t0, 7);
                let mut t1 = $SLL64(t0, 64 - 8);
                t0 = $XOR(t3, t2);
                t2 = $SRL64(t2, 8 - 1);
                t0 = $XOR(t0, t1);
                t1 = $SLL64(t1, 8 - 1);
                t0 = $XOR(t0, t2);
                t0 = $XOR(t0, t1);
                t3 = $SRL64(x[7], 6);
                t2 = $SLL64(x[7], 64 - 61);
                x[0] = $ADD64(x[0], t0);
                t1 = $SRL64(x[7], 19);
                t3 = $XOR(t3, t2);
                t2 = $SLL64(t2, 61 - 19);
                t3 = $XOR(t3, t1);
                t1 = $SRL64(t1, 61 - 19);
                t3 = $XOR(t3, t2);
                t3 = $XOR(t3, t1);
                x[0] = $ADD64(x[0], t3);
                let temp = x[0];
                x[0] = x[1];
                x[1] = x[2];
                x[2] = x[3];
                x[3] = x[4];
                x[4] = x[5];
                x[5] = x[6];
                x[6] = x[7];
                x[7] = temp;
                $ADD64(x[7], k64)
            }
        };
    }

    fn_sha512_update_x!(sha512_update_x_avx, __m128i, {
        ADD64 = _mm_add_epi64,
        ALIGNR8 = _mm_alignr_epi8,
        SRL64 = _mm_srli_epi64,
        SLL64 = _mm_slli_epi64,
        XOR = _mm_xor_si128,
    });

    fn_sha512_update_x!(sha512_update_x_avx2, __m256i, {
        ADD64 = _mm256_add_epi64,
        ALIGNR8 = _mm256_alignr_epi8,
        SRL64 = _mm256_srli_epi64,
        SLL64 = _mm256_slli_epi64,
        XOR = _mm256_xor_si256,
    });

    #[inline(always)]
    fn cast_ms(ms: &MsgSchedule) -> &[u64; 16] {
        unsafe { &*(ms as *const MsgSchedule as *const [u64; 16]) }
    }

    #[inline(always)]
    fn cast_rs(rs: &RoundStates) -> &[u64; 80] {
        unsafe { &*(rs as *const RoundStates as *const [u64; 80]) }
    }

    #[inline(always)]
    unsafe fn sha512_compress_avx(state: &mut State512, block: &[u8]) {
        let mut ms = [_mm_setzero_si128(); 8];
        let mut x = [_mm_setzero_si128(); 8];
        let mut current_state = *state;
        load_data_avx(&mut x, &mut ms, block.as_ptr() as *const __m128i);
        rounds_0_63_avx(&mut current_state, &mut x, &mut ms);
        rounds_64_79(&mut current_state, &ms);
        accumulate_state(state, &current_state);
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn sha512_blocks(state: &mut State512, blocks: &[u8]) {
        let n = blocks.len() / 128;
        let mut start = 0;
        if n & 1 != 0 {
            sha512_compress_avx(state, &blocks[..128]);
            start = 1;
        }
        let mut ms = [_mm_setzero_si128(); 8];
        let mut t2 = [_mm_setzero_si128(); 40];
        let mut x = [_mm256_setzero_si256(); 8];
        for i in (start..n).step_by(2) {
            let data = unsafe { blocks.as_ptr().add(i * 128) } as *const __m128i;
            load_data_avx2(&mut x, &mut ms, &mut t2, data);
            let mut current_state = *state;
            rounds_0_63_avx2(&mut current_state, &mut x, &mut ms, &mut t2);
            rounds_64_79(&mut current_state, &ms);
            accumulate_state(state, &current_state);
            current_state = *state;
            process_second_block(&mut current_state, &t2);
            accumulate_state(state, &current_state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        assert_eq!(oneshot(Algo::Crc32, b"123456789"), "cbf43926");
        assert_eq!(oneshot(Algo::Md5, b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            oneshot(Algo::Md5, b"abc"),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            oneshot(Algo::Sha1, b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            oneshot(Algo::Sha256, b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            oneshot(Algo::Sha512, b""),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            oneshot(Algo::Sha512, b"abc"),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );

        let m1 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(oneshot(Algo::Md5, m1), "8215ef0796a20bcaaae116d3876c664a");
        assert_eq!(
            oneshot(Algo::Sha1, m1),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        assert_eq!(
            oneshot(Algo::Sha256, m1),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            oneshot(Algo::Sha512, m1),
            "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c335\
             96fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445"
        );

        let m2 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn\
                   hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(
            oneshot(Algo::Sha512, m2),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );
    }

    #[test]
    fn streaming_matches_oneshot() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        for algo in Algo::all() {
            for split in [0usize, 1, 55, 63, 64, 65, 111, 127, 128, 129, 500, 1000] {
                let mut h = Hasher::new(algo);
                h.update(&data[..split]);
                h.update(&data[split..]);
                assert_eq!(
                    h.finalize(),
                    oneshot(algo, &data),
                    "{} split {}",
                    algo.name(),
                    split
                );
            }
        }
    }

    #[test]
    fn large_sha512_streaming() {
        let data: Vec<u8> = (0..1_000_000u32).map(|i| (i * 31 + 17) as u8).collect();
        let mut h = Sha512::new();
        for chunk in data.chunks(4097) {
            h.update(chunk);
        }
        assert_eq!(hex(&h.finalize()), oneshot(Algo::Sha512, &data));
    }

    #[test]
    fn crc32_slicing_matches_bitwise() {
        let mut data = vec![0u8; 8193];
        let mut state = 0x1234_5678_9abc_def0u64;
        for b in &mut data {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (state >> 33) as u8;
        }
        for len in [0usize, 1, 7, 8, 9, 15, 16, 63, 64, 65, 1024, 8193] {
            let mut h = Crc32::new();
            h.update(&data[..len]);
            assert_eq!(h.finalize(), crc32_bitwise(&data[..len]), "len {len}");
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ni_matches_scalar() {
        if !sha_ni_available() {
            return;
        }
        let data: Vec<u8> = (0..(1u32 << 16) + 64)
            .map(|i| (i.wrapping_mul(31).wrapping_add(7)) as u8)
            .collect();

        for len in [64usize, 128, 192, 4096, 1 << 16] {
            let mut s1 = [
                0x6745_2301u32,
                0xefcd_ab89,
                0x98ba_dcfe,
                0x1032_5476,
                0xc3d2_e1f0,
            ];
            let mut s2 = s1;
            sha1_blocks_scalar(&mut s1, &data[..len]);
            unsafe { ni::sha1_blocks(&mut s2, &data[..len]) };
            assert_eq!(s1, s2, "sha1 len {len}");

            let mut s1 = [
                0x6a09_e667u32,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ];
            let mut s2 = s1;
            sha256_blocks_scalar(&mut s1, &data[..len]);
            unsafe { ni::sha256_blocks(&mut s2, &data[..len]) };
            assert_eq!(s1, s2, "sha256 len {len}");
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn sha512_avx2_matches_scalar() {
        if !avx2_available() {
            return;
        }
        let data: Vec<u8> = (0..(1u32 << 17))
            .map(|i| (i.wrapping_mul(2654435761).wrapping_add(11)) as u8)
            .collect();
        let init = [
            0x6a09_e667_f3bc_c908u64,
            0xbb67_ae85_84ca_a73b,
            0x3c6e_f372_fe94_f82b,
            0xa54f_f53a_5f1d_36f1,
            0x510e_527f_ade6_82d1,
            0x9b05_688c_2b3e_6c1f,
            0x1f83_d9ab_fb41_bd6b,
            0x5be0_cd19_137e_2179,
        ];
        for blocks in [1usize, 2, 3, 4, 5, 17, 64, 511, 512] {
            let len = blocks * 128;
            let mut s1 = init;
            for block in data[..len].chunks_exact(128) {
                sha512_compress(&mut s1, block.try_into().unwrap());
            }
            let mut s2 = init;
            unsafe { ni::sha512_blocks(&mut s2, &data[..len]) };
            assert_eq!(s1, s2, "sha512 blocks {blocks}");
        }
    }
}
