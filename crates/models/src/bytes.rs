#[cfg(target_arch = "x86_64")]
use archmage::prelude::*;
use serde::de::{self, Deserializer, SeqAccess, Visitor};
use std::fmt;

pub fn bytes_flexible<'de, D>(d: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    struct ByteInput;

    impl<'de> Visitor<'de> for ByteInput {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a byte array or hexadecimal string")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut bytes = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(1024 * 1024));
            while let Some(value) = seq.next_element::<u8>()? {
                bytes.push(value);
            }
            Ok(bytes)
        }

        fn visit_bytes<E: de::Error>(self, value: &[u8]) -> Result<Self::Value, E> {
            self.visit_str(std::str::from_utf8(value).map_err(E::custom)?)
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
            decode(value).map_err(E::custom)
        }
    }

    d.deserialize_any(ByteInput)
}

fn decode(text: &str) -> Result<Vec<u8>, &'static str> {
    let text = text.trim();
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    let mut bytes = Vec::with_capacity(text.len() / 2);
    #[cfg(target_arch = "x86_64")]
    let text = if text.len() >= 32 {
        if let Some(token) = X64V3Token::summon() {
            let consumed = decode_avx2(token, text.as_bytes(), &mut bytes);
            &text[consumed..]
        } else {
            text
        }
    } else {
        text
    };
    decode_scalar(text, &mut bytes)?;
    Ok(bytes)
}

fn decode_scalar(text: &str, bytes: &mut Vec<u8>) -> Result<(), &'static str> {
    let mut high = None;
    for ch in text.chars().filter(|c| !c.is_whitespace()) {
        let digit =
            ch.to_digit(16)
                .ok_or("hex byte string must contain ASCII hexadecimal digits")? as u8;
        if let Some(upper) = high.take() {
            bytes.push(upper | digit);
        } else {
            high = Some(digit << 4);
        }
    }
    if high.is_some() {
        return Err("hex byte string must have an even number of digits");
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
#[attune(wrap, import_intrinsics)]
fn decode_avx2(_token: X64V3Token, src: &[u8], dst: &mut Vec<u8>) -> usize {
    let start = dst.len();
    let zero = _mm256_setzero_si256();
    let decimal = _mm256_set1_epi8(b'0' as i8);
    let letter = _mm256_set1_epi8(b'a' as i8);
    let case = _mm256_set1_epi8(0x20);
    let weights = _mm256_set1_epi16(0x0110);
    for block in src.as_chunks::<32>().0 {
        let input = _mm256_loadu_si256(block);
        let number = _mm256_sub_epi8(input, decimal);
        let alpha = _mm256_sub_epi8(_mm256_or_si256(input, case), letter);
        let digit_mask = _mm256_cmpeq_epi8(_mm256_subs_epu8(number, _mm256_set1_epi8(9)), zero);
        let alpha_mask = _mm256_cmpeq_epi8(_mm256_subs_epu8(alpha, _mm256_set1_epi8(5)), zero);
        if _mm256_movemask_epi8(_mm256_or_si256(digit_mask, alpha_mask)) != -1 {
            break;
        }
        let value = _mm256_blendv_epi8(
            number,
            _mm256_add_epi8(alpha, _mm256_set1_epi8(10)),
            alpha_mask,
        );
        let pairs = _mm256_maddubs_epi16(value, weights);
        let packed = _mm_packus_epi16(
            _mm256_castsi256_si128(pairs),
            _mm256_extracti128_si256::<1>(pairs),
        );
        let mut bytes = [0u8; 16];
        _mm_storeu_si128(&mut bytes, packed);
        dst.extend_from_slice(&bytes);
    }
    (dst.len() - start) * 2
}

#[cfg(test)]
mod tests {
    use super::{bytes_flexible, decode, decode_scalar};
    use serde_json::json;

    fn reference(text: &str) -> Result<Vec<u8>, &'static str> {
        let mut result = Vec::new();
        decode_scalar(text, &mut result)?;
        Ok(result)
    }

    #[test]
    fn decode_matches_reference_across_alignments_and_tails() {
        let mut source = String::new();
        for n in (0..=255u8).cycle().take(1024) {
            source.push_str(&format!("{n:02x}{n:02X}"));
        }
        for offset in 0..32 {
            for len in (0..=132).chain([511, 512, 513, 2048]) {
                let text = &source[offset..offset + len];
                assert_eq!(decode(text), reference(text), "{offset} {len}");
            }
        }
    }

    #[test]
    fn every_ascii_value_in_every_lane_and_irregular_suffixes() {
        let mut data = [b'7'; 96];
        for lane in 0..32 {
            for byte in 0..=127u8 {
                data[32 + lane] = byte;
                let text = std::str::from_utf8(&data).unwrap();
                assert_eq!(decode(text), reference(text), "{lane} {byte}");
            }
            data[32 + lane] = b'7';
            for separator in [
                " ", "\t", "\u{000b}", "\u{2003}", "\u{00a0}", "Ç", "😀", "Ｆ",
            ] {
                let mut text = "7e".repeat(80);
                text.insert_str(32 + lane, separator);
                assert_eq!(decode(&text), reference(&text));
            }
        }
    }

    #[test]
    fn serde_byte_strings_still_carry_hex_text() {
        use serde::de::value::{BorrowedBytesDeserializer, Error};
        let input = BorrowedBytesDeserializer::<Error>::new(b"0A10");
        assert_eq!(bytes_flexible(input).unwrap(), [10, 16]);
        let invalid = BorrowedBytesDeserializer::<Error>::new(b"\xff0");
        assert!(bytes_flexible(invalid).is_err());
    }

    #[test]
    fn borrowed_owned_and_streaming_deserializers_agree() {
        for input in [
            json!([0, 15, 255]),
            json!(" 0X00 0fFf "),
            json!("0x000f\u{2003}FF"),
        ] {
            let text = input.to_string();
            let mut reader = serde_json::Deserializer::from_str(&text);
            assert_eq!(bytes_flexible(&mut reader).unwrap(), [0, 15, 255]);
            assert_eq!(bytes_flexible(&input).unwrap(), [0, 15, 255]);
            assert_eq!(bytes_flexible(input).unwrap(), [0, 15, 255]);
        }
        for input in [
            json!(null),
            json!(-1),
            json!(true),
            json!({}),
            json!([0, -1]),
            json!([256]),
            json!([0, 1.5]),
            json!([1, "2"]),
        ] {
            assert!(bytes_flexible(input).is_err());
        }
    }
}
