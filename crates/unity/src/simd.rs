use memchr::{memchr, memrchr};

#[cfg(target_arch = "x86_64")]
use archmage::prelude::*;

#[derive(Clone, Copy, Debug)]
pub enum SimdBackend {
    #[cfg(target_arch = "x86_64")]
    Avx2(X64V3Token),
    Scalar,
}

impl SimdBackend {
    pub fn detect() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            if let Some(token) = X64V3Token::summon() {
                return Self::Avx2(token);
            }
        }
        Self::Scalar
    }

    pub fn as_str(self) -> &'static str {
        match self {
            #[cfg(target_arch = "x86_64")]
            Self::Avx2(_) => "avx2",
            Self::Scalar => "scalar",
        }
    }
}

fn fold_weight(b: u8) -> u8 {
    match b {
        b'e' | b't' | b'a' | b'o' | b'i' | b'n' | b' ' | b'_' => 1,
        b's' | b'h' | b'r' | b'd' | b'l' | b'c' | b'u' => 2,
        b'0'..=b'9' | b'm' | b'f' | b'p' | b'g' | b'w' | b'y' | b'b' => 3,
        _ => 4,
    }
}

#[derive(Clone, Debug)]
pub struct FoldMatcher {
    pattern: Box<[u8]>,
    offsets: [usize; 2],
    packed: Option<(u64, u64, u64)>,
}

impl FoldMatcher {
    pub fn new(pattern: &[u8]) -> Option<Self> {
        if !(2..=256).contains(&pattern.len()) || !pattern.is_ascii() || pattern.contains(&0) {
            return None;
        }
        let pattern = pattern.to_ascii_lowercase().into_boxed_slice();
        let offsets = rare_offsets(&pattern);
        let packed = (pattern.len() <= 8).then(|| {
            let mut word = [0u8; 8];
            let mut fold = [0u8; 8];
            word[..pattern.len()].copy_from_slice(&pattern);
            for (m, &c) in fold.iter_mut().zip(pattern.iter()) {
                if c.is_ascii_alphabetic() {
                    *m = 32;
                }
            }
            (
                u64::from_le_bytes(fold),
                u64::MAX >> ((8 - pattern.len()) * 8),
                u64::from_le_bytes(word),
            )
        });
        Some(Self {
            pattern,
            offsets,
            packed,
        })
    }

    pub fn pattern_len(&self) -> usize {
        self.pattern.len()
    }

    pub fn visit_matches<E>(
        &self,
        backend: SimdBackend,
        src: &[u8],
        mut visit: impl FnMut(usize) -> Result<usize, E>,
    ) -> Result<(), E> {
        fold_candidates(backend, src, &self.pattern, self.offsets, |at| {
            let hit = if self.pattern.len() == 2 {
                true
            } else if let Some((fold, mask, value)) = self.packed {
                if let Some(word) = src[at..].first_chunk::<8>() {
                    (u64::from_le_bytes(*word) | fold) & mask == value
                } else {
                    src[at..at + self.pattern.len()].eq_ignore_ascii_case(&self.pattern)
                }
            } else {
                src[at..at + self.pattern.len()].eq_ignore_ascii_case(&self.pattern)
            };
            if hit {
                visit(at).map(Some)
            } else {
                Ok(None)
            }
        })
    }

    pub fn visit_nul_pool(
        &self,
        backend: SimdBackend,
        pool: &[u8],
        mut visit: impl FnMut(usize, usize) -> bool,
    ) {
        let mut floor = 0usize;
        let _ = self.visit_matches(backend, pool, |at| {
            if at < floor {
                return Ok::<usize, ()>(floor);
            }
            let start = memrchr(0, &pool[floor..at]).map_or(floor, |p| floor + p + 1);
            let after = at + self.pattern.len();
            let end = memchr(0, &pool[after..]).map_or(pool.len(), |p| after + p);
            floor = end.saturating_add(1);
            if !visit(start, end) {
                return Err(());
            }
            Ok(floor)
        });
    }
}

fn rare_offsets(pattern: &[u8]) -> [usize; 2] {
    let first = (0..pattern.len())
        .max_by_key(|&i| fold_weight(pattern[i].to_ascii_lowercase()))
        .unwrap();
    let left = pattern[first].to_ascii_lowercase();
    let second = (0..pattern.len())
        .filter(|&i| i != first)
        .max_by_key(|&i| {
            let b = pattern[i].to_ascii_lowercase();
            (fold_weight(b) + u8::from(b != left), i.abs_diff(first))
        })
        .unwrap();
    [first, second]
}

fn fold_candidates<E>(
    backend: SimdBackend,
    src: &[u8],
    pattern: &[u8],
    [a, b]: [usize; 2],
    callback: impl FnMut(usize) -> Result<Option<usize>, E>,
) -> Result<(), E> {
    let Some(last) = src.len().checked_sub(pattern.len()) else {
        return Ok(());
    };
    let key = [
        pattern[a].to_ascii_lowercase(),
        pattern[b].to_ascii_lowercase(),
    ];
    let left = &src[a..=a + last];
    let right = &src[b..=b + last];
    match backend {
        #[cfg(target_arch = "x86_64")]
        SimdBackend::Avx2(token) => fold_probes_avx2(token, left, right, key, callback),
        SimdBackend::Scalar => fold_probes_scalar(left, right, key, callback),
    }
}

fn fold_probes_scalar<E>(
    left: &[u8],
    right: &[u8],
    key: [u8; 2],
    mut callback: impl FnMut(usize) -> Result<Option<usize>, E>,
) -> Result<(), E> {
    let [a, b] = key;
    let mut floor = 0usize;
    for (at, (&u, &v)) in left.iter().zip(right).enumerate() {
        if at >= floor && u.to_ascii_lowercase() == a && v.to_ascii_lowercase() == b {
            if let Some(next) = callback(at)? {
                floor = next.max(at + 1);
            }
        }
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
#[attune(wrap, import_intrinsics)]
fn fold_probes_avx2<E>(
    _token: X64V3Token,
    left: &[u8],
    right: &[u8],
    key: [u8; 2],
    callback: impl FnMut(usize) -> Result<Option<usize>, E>,
) -> Result<(), E> {
    let mut visit = callback;
    let [a, b] = key;
    let ka = _mm256_set1_epi8(a as i8);
    let kb = _mm256_set1_epi8(b as i8);
    let ma = _mm256_set1_epi8(if a.is_ascii_lowercase() { 32 } else { 0 });
    let mb = _mm256_set1_epi8(if b.is_ascii_lowercase() { 32 } else { 0 });
    let (x_chunks, x_tail) = left.as_chunks::<32>();
    let (y_chunks, y_tail) = right.as_chunks::<32>();
    let mut floor = 0usize;
    for (i, (u, v)) in x_chunks.iter().zip(y_chunks).enumerate() {
        let x = _mm256_or_si256(_mm256_loadu_si256(u), ma);
        let y = _mm256_or_si256(_mm256_loadu_si256(v), mb);
        let found = _mm256_and_si256(_mm256_cmpeq_epi8(x, ka), _mm256_cmpeq_epi8(y, kb));
        let mut mask = _mm256_movemask_epi8(found) as u32;
        if mask == 0 {
            continue;
        }
        let base = i * 32;
        if floor >= base + 32 {
            continue;
        }
        mask &= u32::MAX << floor.saturating_sub(base);
        while mask != 0 {
            let at = base + mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if let Some(next) = visit(at)? {
                floor = next.max(at + 1);
                if floor >= base + 32 {
                    break;
                }
                mask &= u32::MAX << (floor - base);
            }
        }
    }
    let tail_base = x_chunks.len() * 32;
    for (i, (&u, &v)) in x_tail.iter().zip(y_tail).enumerate() {
        let at = tail_base + i;
        if at >= floor && u.to_ascii_lowercase() == a && v.to_ascii_lowercase() == b {
            if let Some(next) = visit(at)? {
                floor = next.max(at + 1);
            }
        }
    }
    Ok(())
}

pub fn contains_bytes(
    backend: SimdBackend,
    haystack: &[u8],
    needle: &[u8],
    case_sensitive: bool,
) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    if case_sensitive {
        return memchr::memmem::find(haystack, needle).is_some();
    }
    if let [target] = needle {
        return if target.is_ascii_alphabetic() {
            memchr::memchr2(
                target.to_ascii_lowercase(),
                target.to_ascii_uppercase(),
                haystack,
            )
            .is_some()
        } else {
            memchr(*target, haystack).is_some()
        };
    }
    let offsets = if needle.len() == 2 {
        [0, 1]
    } else if haystack.len() < 256 {
        let mid = needle.len() / 2;
        let a = if fold_weight(needle[mid].to_ascii_lowercase())
            > fold_weight(needle[0].to_ascii_lowercase())
        {
            mid
        } else {
            0
        };
        [a, needle.len() - 1]
    } else {
        rare_offsets(&needle[..needle.len().min(256)])
    };
    fold_candidates(backend, haystack, needle, offsets, |at| {
        if needle.len() == 2 || haystack[at..at + needle.len()].eq_ignore_ascii_case(needle) {
            Err(())
        } else {
            Ok(None)
        }
    })
    .is_err()
}

pub fn count_nul_records_matching(
    backend: SimdBackend,
    src: &[u8],
    key: [u8; 2],
    pair: bool,
    case_insensitive: bool,
) -> u64 {
    if key[0] == 0 || (pair && key[1] == 0) {
        return 0;
    }
    let offset = usize::from(pair);
    if src.len() <= offset {
        return 0;
    }
    match backend {
        #[cfg(target_arch = "x86_64")]
        SimdBackend::Avx2(token) => {
            if pair {
                if case_insensitive {
                    brief_nul_avx2::<true, true>(token, src, key)
                } else {
                    brief_nul_avx2::<true, false>(token, src, key)
                }
            } else if case_insensitive {
                brief_nul_avx2::<false, true>(token, src, key)
            } else {
                brief_nul_avx2::<false, false>(token, src, key)
            }
        }
        SimdBackend::Scalar => brief_nul_scalar(src, key, pair, case_insensitive),
    }
}

fn brief_nul_scalar(src: &[u8], key: [u8; 2], pair: bool, case_insensitive: bool) -> u64 {
    let norm = |b: u8| {
        if case_insensitive {
            b.to_ascii_lowercase()
        } else {
            b
        }
    };
    let a = norm(key[0]);
    let b = norm(key[1]);
    let mut total = 0u64;
    let mut carry = 0u64;
    for (i, &x) in src.iter().enumerate() {
        if x == 0 {
            total += carry;
            carry = 0;
        } else if norm(x) == a && (!pair || src.get(i + 1).is_some_and(|&y| norm(y) == b)) {
            carry = 1;
        }
    }
    total + carry
}

#[cfg(target_arch = "x86_64")]
#[attune(wrap, import_intrinsics)]
fn brief_nul_avx2<const PAIR: bool, const CASE: bool>(
    _token: X64V3Token,
    src: &[u8],
    key: [u8; 2],
) -> u64 {
    let [a, b] = key;
    let lower = |c: u8| if CASE { c.to_ascii_lowercase() } else { c };
    let ma = _mm256_set1_epi8(if CASE && a.is_ascii_alphabetic() {
        32
    } else {
        0
    });
    let mb = _mm256_set1_epi8(if CASE && b.is_ascii_alphabetic() {
        32
    } else {
        0
    });
    let ka = _mm256_set1_epi8(lower(a) as i8);
    let kb = _mm256_set1_epi8(lower(b) as i8);
    let nul = _mm256_set1_epi8(0);
    let mut total = 0u64;
    let mut carry = 0u64;
    let offset = usize::from(PAIR);
    let left = src.as_chunks::<32>().0;
    let (right, _) = src[offset..].as_chunks::<32>();
    for (x, y) in left.iter().zip(right) {
        let bytes = _mm256_loadu_si256(x);
        let delim = _mm256_movemask_epi8(_mm256_cmpeq_epi8(bytes, nul)) as u32;
        let first = _mm256_cmpeq_epi8(_mm256_or_si256(bytes, ma), ka);
        let both = if PAIR {
            let second = _mm256_cmpeq_epi8(_mm256_or_si256(_mm256_loadu_si256(y), mb), kb);
            _mm256_and_si256(first, second)
        } else {
            first
        };
        let hits = _mm256_movemask_epi8(both) as u32;
        let sum = u64::from(!delim) + u64::from(hits) + carry;
        total += u64::from((sum as u32 & delim).count_ones());
        carry = sum >> 32;
    }
    let tail = &src[right.len() * 32..];
    for (i, &x) in tail.iter().enumerate() {
        if x == 0 {
            total += carry;
            carry = 0;
        } else if lower(x) == lower(a)
            && (!PAIR || tail.get(i + 1).is_some_and(|&y| lower(y) == lower(b)))
        {
            carry = 1;
        }
    }
    total + carry
}

const TRIGRAM_MIX: u32 = 0x9e37_79b9;

pub fn trigram_hash(t: &[u8]) -> u32 {
    u32::from_le_bytes([t[0], t[1], t[2], 0]).wrapping_mul(TRIGRAM_MIX)
}

#[derive(Clone, Debug)]
pub struct TrigramSignature {
    bits: Box<[u64]>,
    shift: u32,
}

impl TrigramSignature {
    pub fn build(backend: SimdBackend, src: &[u8]) -> Self {
        let words = src.len().div_ceil(64).clamp(1, 4096).next_power_of_two();
        let shift = 32 - (words * 64).ilog2();
        let mut bits = vec![0u64; words].into_boxed_slice();
        let start = match backend {
            #[cfg(target_arch = "x86_64")]
            SimdBackend::Avx2(token) => vector_trigrams_avx2(token, src, shift, &mut bits),
            SimdBackend::Scalar => 0,
        };
        for gram in src[start..].windows(3) {
            let bit = (trigram_hash(gram) >> shift) as usize;
            bits[bit / 64] |= 1u64 << (bit % 64);
        }
        Self { bits, shift }
    }

    pub fn admits_bytes(&self, literal_lower: &[u8]) -> bool {
        if literal_lower.len() < 3 {
            return true;
        }
        literal_lower.windows(3).rev().take(24).all(|gram| {
            let bit = (trigram_hash(gram) >> self.shift) as usize;
            self.bits[bit / 64] & (1u64 << (bit % 64)) != 0
        })
    }

    pub fn admits_query(&self, query: &str) -> bool {
        if !query.is_ascii() || query.len() < 3 {
            return true;
        }
        let lower = query.to_ascii_lowercase();
        self.admits_bytes(lower.as_bytes())
    }
}

#[cfg(target_arch = "x86_64")]
#[attune(wrap, import_intrinsics)]
fn vector_trigrams_avx2(_token: X64V3Token, src: &[u8], shift: u32, bits: &mut [u64]) -> usize {
    let multiplier = _mm256_set1_epi32(TRIGRAM_MIX as i32);
    let mask = _mm256_set1_epi32(0x00ff_ffff);
    let shifts = _mm256_set1_epi32(shift as i32);
    let mut offset = 0usize;
    while let Some(block) = src[offset..].first_chunk::<35>() {
        for i in 0..4 {
            let chunk = block[i..].first_chunk::<32>().unwrap();
            let data = _mm256_loadu_si256(chunk);
            let hashes = _mm256_mullo_epi32(_mm256_and_si256(data, mask), multiplier);
            let positions = _mm256_srlv_epi32(hashes, shifts);
            let mut indices = [0u32; 8];
            _mm256_storeu_si256(&mut indices, positions);
            for idx in indices {
                bits[idx as usize / 64] |= 1u64 << (idx % 64);
            }
        }
        offset += 32;
    }
    offset
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdaptiveProbe {
    Empty,
    First(u8),
    Pair(usize, usize, [u8; 2]),
}

impl AdaptiveProbe {
    pub fn choose_single(src: &[u8], needle: &[u8]) -> Self {
        let Some(&key) = needle.first() else {
            return Self::Empty;
        };
        let first = Self::First(key);
        let width = needle.len().min(32);
        if src.len() < 512 || width < 2 {
            return first;
        }
        let mut counts = [1u32; 256];
        for i in 0..8 {
            let start = (src.len() / 8) * i;
            let end = (start + 64).min(src.len());
            for &x in &src[start..end] {
                counts[x as usize] += 1;
            }
        }
        let density = counts[needle[0] as usize];
        let mut best = u32::MAX;
        let mut choice = first;
        for i in 0..width {
            for j in i + 1..width {
                let score = counts[needle[i] as usize].saturating_mul(counts[needle[j] as usize]);
                if score < best {
                    best = score;
                    choice = Self::Pair(i, j, [needle[i], needle[j]]);
                }
            }
        }
        if best.saturating_mul(4) < density.saturating_mul(512) {
            choice
        } else {
            first
        }
    }

    pub fn visit<E>(
        self,
        backend: SimdBackend,
        src: &[u8],
        mut callback: impl FnMut(usize) -> Result<(), E>,
    ) -> Result<(), E> {
        match self {
            Self::Empty => (0..=src.len()).try_for_each(callback),
            Self::First(b) => {
                for idx in memchr::memchr_iter(b, src) {
                    callback(idx)?;
                }
                Ok(())
            }
            Self::Pair(i, j, [a, b]) => {
                let Some(len) = src.len().checked_sub(i.max(j)) else {
                    return Ok(());
                };
                let left = &src[i..i + len];
                let right = &src[j..j + len];
                match backend {
                    #[cfg(target_arch = "x86_64")]
                    SimdBackend::Avx2(token) => {
                        probe_pairs_avx2(token, left, right, a, b, callback)
                    }
                    SimdBackend::Scalar => {
                        for (k, (&x, &y)) in left.iter().zip(right).enumerate() {
                            if x == a && y == b {
                                callback(k)?;
                            }
                        }
                        Ok(())
                    }
                }
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[attune(wrap, import_intrinsics)]
fn probe_pairs_avx2<E>(
    _token: X64V3Token,
    left: &[u8],
    right: &[u8],
    a: u8,
    b: u8,
    callback: impl FnMut(usize) -> Result<(), E>,
) -> Result<(), E> {
    let mut visit = callback;
    let va = _mm256_set1_epi8(a as i8);
    let vb = _mm256_set1_epi8(b as i8);
    let (xs, xt) = left.as_chunks::<32>();
    let (ys, yt) = right.as_chunks::<32>();
    for (k, (x, y)) in xs.iter().zip(ys).enumerate() {
        let hit = _mm256_and_si256(
            _mm256_cmpeq_epi8(_mm256_loadu_si256(x), va),
            _mm256_cmpeq_epi8(_mm256_loadu_si256(y), vb),
        );
        let mut bits = _mm256_movemask_epi8(hit) as u32;
        while bits != 0 {
            visit(k * 32 + bits.trailing_zeros() as usize)?;
            bits &= bits - 1;
        }
    }
    let tail_base = xs.len() * 32;
    for (k, (&x, &y)) in xt.iter().zip(yt).enumerate() {
        if x == a && y == b {
            visit(tail_base + k)?;
        }
    }
    Ok(())
}

pub fn common_prefix_len(backend: SimdBackend, a: &[u8], b: &[u8]) -> usize {
    match backend {
        #[cfg(target_arch = "x86_64")]
        SimdBackend::Avx2(token) => common_prefix_avx2(token, a, b),
        SimdBackend::Scalar => common_prefix_scalar(a, b),
    }
}

fn common_prefix_scalar(a: &[u8], b: &[u8]) -> usize {
    a.iter()
        .zip(b)
        .position(|(x, y)| x != y)
        .unwrap_or_else(|| a.len().min(b.len()))
}

#[cfg(target_arch = "x86_64")]
#[attune(wrap, import_intrinsics)]
fn common_prefix_avx2(_token: X64V3Token, a: &[u8], b: &[u8]) -> usize {
    let left = a.as_chunks::<32>().0;
    let right = b.as_chunks::<32>().0;
    let mut at = 0usize;
    for (x, y) in left.as_chunks::<8>().0.iter().zip(right.as_chunks::<8>().0) {
        let diff =
            |i: usize| _mm256_xor_si256(_mm256_loadu_si256(&x[i]), _mm256_loadu_si256(&y[i]));
        let d0 = _mm256_or_si256(diff(0), diff(1));
        let d1 = _mm256_or_si256(diff(2), diff(3));
        let d2 = _mm256_or_si256(diff(4), diff(5));
        let d3 = _mm256_or_si256(diff(6), diff(7));
        let all = _mm256_or_si256(_mm256_or_si256(d0, d1), _mm256_or_si256(d2, d3));
        if _mm256_testz_si256(all, all) == 0 {
            break;
        }
        at += 8;
    }
    for (x, y) in left[at..].iter().zip(&right[at..]) {
        let same = _mm256_cmpeq_epi8(_mm256_loadu_si256(x), _mm256_loadu_si256(y));
        let mask = !(_mm256_movemask_epi8(same) as u32);
        if mask != 0 {
            return at * 32 + mask.trailing_zeros() as usize;
        }
        at += 1;
    }
    at * 32 + common_prefix_scalar(&a[at * 32..], &b[at * 32..])
}

pub fn scan_u64_eq(backend: SimdBackend, data: &[u8], target: u64, align: usize) -> Vec<usize> {
    if align == 0 || align > 8 || data.len() < 8 {
        return Vec::new();
    }
    let mut hits = Vec::new();
    if align == 8 {
        match backend {
            #[cfg(target_arch = "x86_64")]
            SimdBackend::Avx2(token) => scan_u64_eq_avx2(token, data, target, &mut hits),
            SimdBackend::Scalar => scan_u64_eq_scalar(data, target, 8, &mut hits),
        }
    } else {
        scan_u64_eq_scalar(data, target, align, &mut hits);
    }
    hits
}

fn scan_u64_eq_scalar(data: &[u8], target: u64, step: usize, hits: &mut Vec<usize>) {
    let mut off = 0usize;
    while off + 8 <= data.len() {
        let v = u64::from_le_bytes([
            data[off],
            data[off + 1],
            data[off + 2],
            data[off + 3],
            data[off + 4],
            data[off + 5],
            data[off + 6],
            data[off + 7],
        ]);
        if v == target {
            hits.push(off);
        }
        off += step;
    }
}

#[cfg(target_arch = "x86_64")]
#[attune(wrap, import_intrinsics)]
fn scan_u64_eq_avx2(_token: X64V3Token, data: &[u8], target: u64, hits: &mut Vec<usize>) {
    let needle = _mm256_set1_epi64x(target as i64);
    let (chunks, tail) = data.as_chunks::<32>();
    for (ci, chunk) in chunks.iter().enumerate() {
        let vals = _mm256_loadu_si256(chunk);
        let cmp = _mm256_cmpeq_epi64(vals, needle);
        let mut mask = _mm256_movemask_pd(_mm256_castsi256_pd(cmp)) as u32;
        while mask != 0 {
            let lane = mask.trailing_zeros() as usize;
            hits.push(ci * 32 + lane * 8);
            mask &= mask - 1;
        }
    }
    let tail_base = chunks.len() * 32;
    let mut off = 0usize;
    while off + 8 <= tail.len() {
        let v = u64::from_le_bytes([
            tail[off],
            tail[off + 1],
            tail[off + 2],
            tail[off + 3],
            tail[off + 4],
            tail[off + 5],
            tail[off + 6],
            tail[off + 7],
        ]);
        if v == target {
            hits.push(tail_base + off);
        }
        off += 8;
    }
}

pub fn scan_u64_in_range(backend: SimdBackend, data: &[u8], lo: u64, hi_excl: u64) -> Vec<usize> {
    if lo >= hi_excl || data.len() < 8 {
        return Vec::new();
    }
    let mut hits = Vec::new();
    match backend {
        #[cfg(target_arch = "x86_64")]
        SimdBackend::Avx2(token) => scan_u64_range_avx2(token, data, lo, hi_excl, &mut hits),
        SimdBackend::Scalar => scan_u64_range_scalar(data, lo, hi_excl, &mut hits),
    }
    hits
}

fn scan_u64_range_scalar(data: &[u8], lo: u64, hi_excl: u64, hits: &mut Vec<usize>) {
    let mut off = 0usize;
    while off + 8 <= data.len() {
        let v = u64::from_le_bytes([
            data[off],
            data[off + 1],
            data[off + 2],
            data[off + 3],
            data[off + 4],
            data[off + 5],
            data[off + 6],
            data[off + 7],
        ]);
        if v >= lo && v < hi_excl {
            hits.push(off);
        }
        off += 8;
    }
}

#[cfg(target_arch = "x86_64")]
#[attune(wrap, import_intrinsics)]
fn scan_u64_range_avx2(
    _token: X64V3Token,
    data: &[u8],
    lo: u64,
    hi_excl: u64,
    hits: &mut Vec<usize>,
) {
    let bias = _mm256_set1_epi64x(i64::MIN);
    let vlo_m1 = _mm256_set1_epi64x((lo ^ (i64::MIN as u64)) as i64);
    let vhi = _mm256_set1_epi64x((hi_excl ^ (i64::MIN as u64)) as i64);
    let (chunks, tail) = data.as_chunks::<32>();
    for (ci, chunk) in chunks.iter().enumerate() {
        let vals = _mm256_xor_si256(_mm256_loadu_si256(chunk), bias);
        let ge_lo = _mm256_or_si256(
            _mm256_cmpgt_epi64(vals, vlo_m1),
            _mm256_cmpeq_epi64(vals, vlo_m1),
        );
        let lt_hi = _mm256_cmpgt_epi64(vhi, vals);
        let in_rng = _mm256_and_si256(ge_lo, lt_hi);
        let mut mask = _mm256_movemask_pd(_mm256_castsi256_pd(in_rng)) as u32;
        while mask != 0 {
            let lane = mask.trailing_zeros() as usize;
            hits.push(ci * 32 + lane * 8);
            mask &= mask - 1;
        }
    }
    let tail_base = chunks.len() * 32;
    let mut off = 0usize;
    while off + 8 <= tail.len() {
        let v = u64::from_le_bytes([
            tail[off],
            tail[off + 1],
            tail[off + 2],
            tail[off + 3],
            tail[off + 4],
            tail[off + 5],
            tail[off + 6],
            tail[off + 7],
        ]);
        if v >= lo && v < hi_excl {
            hits.push(tail_base + off);
        }
        off += 8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_probes_handle_empty_and_reversed_offsets() {
        for backend in [SimdBackend::Scalar, SimdBackend::detect()] {
            for data in [
                b"".as_slice(),
                b"one",
                b"price, peach, pears, pineapple, plum, pear",
            ] {
                let mut seen = Vec::new();
                AdaptiveProbe::choose_single(data, b"")
                    .visit(backend, data, |i| {
                        seen.push(i);
                        Ok::<_, ()>(())
                    })
                    .unwrap();
                assert_eq!(seen, (0..=data.len()).collect::<Vec<_>>());
                seen.clear();
                AdaptiveProbe::Pair(2, 0, *b"ap")
                    .visit(backend, data, |i| {
                        seen.push(i);
                        Ok::<_, ()>(())
                    })
                    .unwrap();
                assert_eq!(
                    seen,
                    data.windows(3)
                        .enumerate()
                        .filter(|(_, w)| w[0] == b'p' && w[2] == b'a')
                        .map(|(i, _)| i)
                        .collect::<Vec<_>>()
                );
                AdaptiveProbe::Pair(usize::MAX, 0, *b"xx")
                    .visit(backend, data, |_| Err(()))
                    .unwrap();
            }
        }
    }

    #[test]
    fn folded_contains_matches_byte_windows() {
        let mut text: Vec<_> = (0..=255u8).cycle().take(1056).collect();
        for backend in [SimdBackend::Scalar, SimdBackend::detect()] {
            for key in [
                b"".as_slice(),
                b"A",
                b"!",
                b"aZ",
                b"@Z",
                b"[A]",
                b"a_b",
                b"ABCxyz",
                b"XxXYyYZZ",
                b"ABcdEFghi",
                b"Caf\xc3\xa9",
                b"\0X",
                b"AB\0Cd",
                &[b'a'; 257],
            ] {
                for len in [
                    0, 1, 2, 7, 8, 15, 16, 31, 32, 33, 34, 39, 63, 64, 65, 127, 255, 256, 257, 511,
                    512, 513, 1024,
                ] {
                    for offset in [0, 1, 7, 15, 31] {
                        let slice = &mut text[offset..offset + len];
                        for insert in [false, true] {
                            if insert && key.len() <= len {
                                slice[len - key.len()..].copy_from_slice(&key.to_ascii_uppercase());
                            }
                            let expected = key.is_empty()
                                || slice
                                    .windows(key.len())
                                    .any(|w| w.eq_ignore_ascii_case(key));
                            assert_eq!(
                                contains_bytes(backend, slice, key, false),
                                expected,
                                "{offset} {len} {key:?}"
                            );
                        }
                    }
                }
            }
        }
        for key in 0..=255u8 {
            for c in 0..=255u8 {
                let haystack = [c; 64];
                assert_eq!(
                    contains_bytes(SimdBackend::detect(), &haystack, &[key, key], false),
                    c.eq_ignore_ascii_case(&key)
                );
            }
        }
    }
    #[test]
    fn fold_nul_pool_matches_scalar_across_alignments() {
        let detected = SimdBackend::detect();
        let pool = b"Alpha\0PlayerController\0SecretPLAYER\0zzzz\0CheckLicense\0PLAYER\0x\0";
        for needle in ["player", "CHECK", "cr", "zz", "license", "secretplayer"] {
            let m = FoldMatcher::new(needle.as_bytes()).unwrap();
            let mut a = Vec::new();
            let mut b = Vec::new();
            m.visit_nul_pool(detected, pool, |s, e| {
                a.push((s, e));
                true
            });
            m.visit_nul_pool(SimdBackend::Scalar, pool, |s, e| {
                b.push((s, e));
                true
            });
            assert_eq!(a, b, "needle={needle}");
        }

        let mut big = Vec::new();
        for i in 0..120 {
            if i % 17 == 0 {
                big.extend_from_slice(b"Hit_PLAYER_End\0");
            } else {
                big.extend_from_slice(b"OrdinarySymbolName\0");
            }
        }
        let m = FoldMatcher::new(b"player").unwrap();
        let mut avx_hits = Vec::new();
        let mut sca_hits = Vec::new();
        m.visit_nul_pool(detected, &big, |s, e| {
            avx_hits.push((s, e));
            true
        });
        m.visit_nul_pool(SimdBackend::Scalar, &big, |s, e| {
            sca_hits.push((s, e));
            true
        });
        assert_eq!(avx_hits, sca_hits);
        assert_eq!(avx_hits.len(), 8);
    }

    #[test]
    fn count_nul_records_parity() {
        let detected = SimdBackend::detect();
        let mut state = 1337u32;
        for len in [0usize, 1, 2, 31, 32, 33, 64, 129, 513] {
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                buf.push(b"aAbBcCxX\0\0\0__--"[((state >> 28) as usize) % 15]);
            }
            for key in [*b"ab", *b"xX", *b"--", *b"zz"] {
                for pair in [false, true] {
                    for ci in [false, true] {
                        assert_eq!(
                            count_nul_records_matching(detected, &buf, key, pair, ci),
                            count_nul_records_matching(SimdBackend::Scalar, &buf, key, pair, ci),
                            "len={len} key={key:?} pair={pair} ci={ci}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn trigram_probe_prefix_and_u64_scanners_parity() {
        let detected = SimdBackend::detect();
        let blob = b"assembly-csharp\0playercontroller\0checklicense\0unityengine.coremodule\0";
        let sig_avx = TrigramSignature::build(detected, blob);
        let sig_sca = TrigramSignature::build(SimdBackend::Scalar, blob);
        assert!(sig_avx.admits_query("PlayerController"));
        assert!(sig_sca.admits_query("CheckLicense"));
        assert_eq!(sig_avx.bits, sig_sca.bits);

        let mut bin = vec![0x00u8; 700];
        bin[120..124].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        bin[512..516].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let probe = AdaptiveProbe::choose_single(&bin, &[0xde, 0xad, 0xbe, 0xef]);
        let mut h_avx = Vec::new();
        let mut h_sca = Vec::new();
        probe
            .visit(detected, &bin, |i| {
                h_avx.push(i);
                Ok::<(), ()>(())
            })
            .unwrap();
        probe
            .visit(SimdBackend::Scalar, &bin, |i| {
                h_sca.push(i);
                Ok::<(), ()>(())
            })
            .unwrap();
        assert_eq!(h_avx, h_sca);
        assert!(h_avx.contains(&120) && h_avx.contains(&512));

        let mut b2 = bin.clone();
        b2[600] ^= 0x80;
        assert_eq!(common_prefix_len(detected, &bin, &b2), 600);
        assert_eq!(common_prefix_len(SimdBackend::Scalar, &bin, &b2), 600);

        let mut table = Vec::new();
        let values = [
            0u64,
            0x1400_0100,
            0x1800_0000,
            42,
            0x1800_1234,
            u64::MAX,
            42,
            0x1800_ffff,
            0x1801_0000,
            0x9000_0000_0000_0000,
            42,
        ];
        for v in values {
            table.extend_from_slice(&v.to_le_bytes());
        }
        assert_eq!(
            scan_u64_eq(detected, &table, 42, 8),
            scan_u64_eq(SimdBackend::Scalar, &table, 42, 8)
        );
        assert_eq!(scan_u64_eq(detected, &table, 42, 8), vec![24, 48, 80]);
        assert_eq!(
            scan_u64_in_range(detected, &table, 0x1800_0000, 0x1801_0000),
            scan_u64_in_range(SimdBackend::Scalar, &table, 0x1800_0000, 0x1801_0000)
        );
        assert_eq!(
            scan_u64_in_range(detected, &table, 0x1800_0000, 0x1801_0000),
            vec![16, 32, 56]
        );
    }
}
