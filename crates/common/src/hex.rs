#[cfg(target_arch = "x86_64")]
use archmage::prelude::*;

const HEX_LUT: &[u8; 16] = b"0123456789abcdef";

pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = vec![0u8; bytes.len() * 2];
    encode(bytes, &mut out);
    unsafe { String::from_utf8_unchecked(out) }
}

fn encode(bytes: &[u8], out: &mut [u8]) {
    #[cfg(target_arch = "x86_64")]
    if bytes.len() >= 32 {
        if let Some(token) = X64V3Token::summon() {
            return encode_avx2(token, bytes, out);
        }
    }
    encode_scalar(bytes, out);
}

fn encode_scalar(bytes: &[u8], out: &mut [u8]) {
    for (&b, pair) in bytes.iter().zip(out.as_chunks_mut::<2>().0) {
        *pair = [HEX_LUT[(b >> 4) as usize], HEX_LUT[(b & 0x0f) as usize]];
    }
}

#[cfg(target_arch = "x86_64")]
#[attune(wrap, import_intrinsics)]
fn encode_avx2(_token: X64V3Token, bytes: &[u8], out: &mut [u8]) {
    let digits = _mm256_broadcastsi128_si256(_mm_loadu_si128(HEX_LUT));
    let mask = _mm256_set1_epi8(15);
    let (blocks, tail) = bytes.as_chunks::<32>();
    let (pairs, remainder) = out.as_chunks_mut::<64>();
    for (block, pair) in blocks.iter().zip(pairs) {
        let input = _mm256_permute4x64_epi64::<0xd8>(_mm256_loadu_si256(block));
        let high = _mm256_and_si256(_mm256_srli_epi16::<4>(input), mask);
        let low = _mm256_and_si256(input, mask);
        let halves = pair.as_chunks_mut::<32>().0;
        _mm256_storeu_si256(
            &mut halves[0],
            _mm256_shuffle_epi8(digits, _mm256_unpacklo_epi8(high, low)),
        );
        _mm256_storeu_si256(
            &mut halves[1],
            _mm256_shuffle_epi8(digits, _mm256_unpackhi_epi8(high, low)),
        );
    }
    encode_scalar(tail, remainder);
}

#[cfg(test)]
mod tests {
    use super::to_hex;

    #[test]
    fn encodes_known_vectors() {
        assert_eq!(to_hex(&[]), "");
        assert_eq!(to_hex(&[0x00, 0x0f, 0x90, 0xc3, 0xff]), "000f90c3ff");
        assert_eq!(to_hex(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
    }

    #[test]
    fn matches_format_macro_reference() {
        let bytes: Vec<u8> = (0u16..=255).map(|b| b as u8).collect();
        let reference: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(to_hex(&bytes), reference);
    }

    #[test]
    fn matches_scalar_for_every_alignment_and_tail() {
        let data: Vec<_> = (0..=u8::MAX).cycle().take(32_800).collect();
        for offset in 0..32 {
            for len in (0..=130).chain([255, 256, 257, 32_767, 32_768, 32_769]) {
                let input = &data[offset..offset + len];
                let mut scalar = vec![0xa5; 2 * len];
                super::encode_scalar(input, &mut scalar);
                assert_eq!(
                    to_hex(input).as_bytes(),
                    scalar,
                    "offset {offset}, len {len}"
                );
            }
        }
    }
}
