#[cfg(target_arch = "x86_64")]
use archmage::prelude::*;

pub const RTR_MAGIC: u32 = 0x0052_5452;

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

pub fn simd_backend_name() -> &'static str {
    SimdBackend::detect().as_str()
}

pub fn scan_rtr_magic(data: &[u8], align: usize) -> Vec<usize> {
    scan_rtr_magic_with(SimdBackend::detect(), data, align)
}

pub fn scan_rtr_magic_with(backend: SimdBackend, data: &[u8], align: usize) -> Vec<usize> {
    if data.len() < 4 {
        return Vec::new();
    }
    let step = if align == 8 { 8 } else { 4 };
    match backend {
        #[cfg(target_arch = "x86_64")]
        SimdBackend::Avx2(token) => scan_rtr_magic_avx2(token, data, step),
        SimdBackend::Scalar => scan_rtr_magic_scalar(data, step),
    }
}

pub fn scan_rtr_magic_scalar(data: &[u8], align: usize) -> Vec<usize> {
    let step = align.max(1);
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= data.len() {
        let v = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
        if v == RTR_MAGIC {
            out.push(off);
        }
        off += step;
    }
    out
}

#[cfg(target_arch = "x86_64")]
#[attune(wrap, import_intrinsics)]
fn scan_rtr_magic_avx2(_token: X64V3Token, data: &[u8], align: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let needle = _mm256_set1_epi32(RTR_MAGIC as i32);
    let step = if align == 8 { 8 } else { 4 };
    let align_mask = if step == 8 { 0b0101_0101u32 } else { 0xFFu32 };
    let mut off = 0usize;
    while off + 32 <= data.len() {
        let chunk: &[u8; 32] = data[off..off + 32].try_into().unwrap();
        let vec = _mm256_loadu_si256(chunk);
        let cmp = _mm256_cmpeq_epi32(vec, needle);
        let mut mask = (_mm256_movemask_ps(_mm256_castsi256_ps(cmp)) as u32) & align_mask;
        while mask != 0 {
            let lane = mask.trailing_zeros() as usize;
            out.push(off + lane * 4);
            mask &= mask - 1;
        }
        off += 32;
    }
    while off + 4 <= data.len() {
        let v = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
        if v == RTR_MAGIC {
            out.push(off);
        }
        off += step;
    }
    out
}

pub fn scan_aligned_u64_in_range(data: &[u8], min_va: u64, max_va: u64) -> Vec<usize> {
    scan_aligned_u64_in_range_with(SimdBackend::detect(), data, min_va, max_va)
}

pub fn scan_aligned_u64_in_range_with(
    backend: SimdBackend,
    data: &[u8],
    min_va: u64,
    max_va: u64,
) -> Vec<usize> {
    if data.len() < 8 || min_va >= max_va {
        return Vec::new();
    }
    match backend {
        #[cfg(target_arch = "x86_64")]
        SimdBackend::Avx2(token) => scan_u64_in_range_avx2(token, data, min_va, max_va),
        SimdBackend::Scalar => scan_aligned_u64_in_range_scalar(data, min_va, max_va),
    }
}

pub fn scan_aligned_u64_in_range_scalar(data: &[u8], min_va: u64, max_va: u64) -> Vec<usize> {
    if min_va >= max_va {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 8 <= data.len() {
        let v = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
        if v >= min_va && v < max_va {
            out.push(off);
        }
        off += 8;
    }
    out
}

#[cfg(target_arch = "x86_64")]
#[attune(wrap, import_intrinsics)]
fn scan_u64_in_range_avx2(_token: X64V3Token, data: &[u8], min_va: u64, max_va: u64) -> Vec<usize> {
    let mut out = Vec::new();
    let sign = i64::MIN as u64;
    let lo_b = _mm256_set1_epi64x((min_va ^ sign) as i64);
    let hi_b = _mm256_set1_epi64x((max_va ^ sign) as i64);
    let sign_v = _mm256_set1_epi64x(sign as i64);
    let mut off = 0usize;
    while off + 32 <= data.len() {
        let chunk: &[u8; 32] = data[off..off + 32].try_into().unwrap();
        let v = _mm256_loadu_si256(chunk);
        let biased = _mm256_xor_si256(v, sign_v);
        let lt_lo = _mm256_cmpgt_epi64(lo_b, biased);
        let lt_hi = _mm256_cmpgt_epi64(hi_b, biased);
        let in_range = _mm256_andnot_si256(lt_lo, lt_hi);
        let mut mask = _mm256_movemask_pd(_mm256_castsi256_pd(in_range)) as u32;
        while mask != 0 {
            let lane = mask.trailing_zeros() as usize;
            out.push(off + lane * 8);
            mask &= mask - 1;
        }
        off += 32;
    }
    while off + 8 <= data.len() {
        let v = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
        if v >= min_va && v < max_va {
            out.push(off);
        }
        off += 8;
    }
    out
}

pub fn scan_aligned_u32_in_range(data: &[u8], min_va: u32, max_va: u32) -> Vec<usize> {
    if data.len() < 4 || min_va >= max_va {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= data.len() {
        let v = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        if v >= min_va && v < max_va {
            out.push(off);
        }
        off += 4;
    }
    out
}
