use serde_json::{Map, Value};

pub(super) const MAX_RECORD_BYTES: usize = 1024 * 1024;

#[derive(Debug)]
pub(super) enum Record {
    Result {
        token: Option<u64>,
        class: String,
        data: Value,
    },
    Async {
        kind: char,
        class: String,
        data: Value,
    },
    Stream {
        kind: char,
        text: String,
    },
    Prompt,
    Raw(String),
}

pub(super) fn parse(line: &[u8]) -> Result<Record, String> {
    if line.len() > MAX_RECORD_BYTES {
        return Err("GDB/MI record exceeds 1 MiB".into());
    }
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line == b"(gdb)" || line == b"(gdb) " {
        return Ok(Record::Prompt);
    }
    let mut parser = Parser {
        bytes: line,
        position: 0,
        nodes: 0,
    };
    let token_end = line.iter().take_while(|byte| byte.is_ascii_digit()).count();
    let token = if token_end == 0 {
        None
    } else {
        parser.position = token_end;
        Some(
            std::str::from_utf8(&line[..token_end])
                .map_err(|e| e.to_string())?
                .parse::<u64>()
                .map_err(|e| e.to_string())?,
        )
    };
    let kind = parser.peek();
    match kind {
        Some(b'^' | b'*' | b'+' | b'=') => {
            parser.position += 1;
            let class = parser.identifier()?;
            let mut data = Map::new();
            while parser.peek() == Some(b',') {
                parser.position += 1;
                let (key, value) = parser.result(0)?;
                insert(&mut data, key, value);
            }
            parser.end()?;
            if kind == Some(b'^') {
                Ok(Record::Result {
                    token,
                    class,
                    data: Value::Object(data),
                })
            } else {
                Ok(Record::Async {
                    kind: kind.unwrap_or(b'=') as char,
                    class,
                    data: Value::Object(data),
                })
            }
        }
        Some(b'~' | b'@' | b'&') if token.is_none() => {
            parser.position += 1;
            let text = parser.string()?;
            parser.end()?;
            Ok(Record::Stream {
                kind: kind.unwrap_or(b'&') as char,
                text,
            })
        }
        _ => Ok(Record::Raw(String::from_utf8_lossy(line).into_owned())),
    }
}

fn insert(map: &mut Map<String, Value>, key: String, value: Value) {
    match map.remove(&key) {
        Some(previous) => {
            map.insert(key, serde_json::json!({ "repeated": [previous, value] }));
        }
        None => {
            map.insert(key, value);
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    position: usize,
    nodes: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.peek() != Some(byte) {
            return Err(format!(
                "Expected '{}' at byte {}",
                byte as char, self.position
            ));
        }
        self.position += 1;
        Ok(())
    }

    fn end(&self) -> Result<(), String> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err("Trailing GDB/MI data".into())
        }
    }

    fn identifier(&mut self) -> Result<String, String> {
        let start = self.position;
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            self.position += 1;
        }
        if start == self.position {
            return Err("Missing GDB/MI identifier".into());
        }
        Ok(String::from_utf8_lossy(&self.bytes[start..self.position]).into_owned())
    }

    fn result(&mut self, depth: usize) -> Result<(String, Value), String> {
        let key = self.identifier()?;
        self.expect(b'=')?;
        Ok((key, self.value(depth + 1)?))
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        self.nodes += 1;
        if depth > 64 || self.nodes > 32768 {
            return Err("GDB/MI nesting or item limit exceeded".into());
        }
        match self.peek() {
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b'{') => {
                self.position += 1;
                let mut map = Map::new();
                if self.peek() != Some(b'}') {
                    loop {
                        let (key, value) = self.result(depth)?;
                        insert(&mut map, key, value);
                        if self.peek() != Some(b',') {
                            break;
                        }
                        self.position += 1;
                    }
                }
                self.expect(b'}')?;
                Ok(Value::Object(map))
            }
            Some(b'[') => {
                self.position += 1;
                let mut values = Vec::new();
                if self.peek() != Some(b']') {
                    loop {
                        let value = match self.peek() {
                            Some(b'"' | b'{' | b'[') => self.value(depth + 1)?,
                            _ => {
                                let (key, value) = self.result(depth)?;
                                let mut map = Map::new();
                                map.insert(key, value);
                                Value::Object(map)
                            }
                        };
                        values.push(value);
                        if self.peek() != Some(b',') {
                            break;
                        }
                        self.position += 1;
                    }
                }
                self.expect(b']')?;
                Ok(Value::Array(values))
            }
            _ => Err(format!("Invalid GDB/MI value at byte {}", self.position)),
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut output = Vec::new();
        loop {
            let byte = self.peek().ok_or("Unterminated GDB/MI string")?;
            self.position += 1;
            match byte {
                b'"' => return Ok(String::from_utf8_lossy(&output).into_owned()),
                b'\\' => {
                    let escaped = self.peek().ok_or("Incomplete GDB/MI escape")?;
                    self.position += 1;
                    match escaped {
                        b'a' => output.push(7),
                        b'b' => output.push(8),
                        b'e' => output.push(27),
                        b'f' => output.push(12),
                        b'n' => output.push(b'\n'),
                        b'r' => output.push(b'\r'),
                        b't' => output.push(b'\t'),
                        b'v' => output.push(11),
                        b'\\' | b'"' | b'\'' | b'?' => output.push(escaped),
                        b'0'..=b'7' => {
                            let mut value = (escaped - b'0') as u16;
                            for _ in 0..2 {
                                match self.peek() {
                                    Some(next @ b'0'..=b'7') => {
                                        value = value * 8 + (next - b'0') as u16;
                                        self.position += 1;
                                    }
                                    _ => break,
                                }
                            }
                            if value > 255 {
                                return Err("GDB/MI octal escape exceeds byte range".into());
                            }
                            output.push(value as u8);
                        }
                        b'x' => {
                            let start = self.position;
                            let mut value = 0u16;
                            while let Some(next) =
                                self.peek().and_then(|b| (b as char).to_digit(16))
                            {
                                value = value
                                    .checked_mul(16)
                                    .and_then(|v| v.checked_add(next as u16))
                                    .ok_or("GDB/MI hexadecimal escape overflow")?;
                                self.position += 1;
                                if value > 255 {
                                    return Err(
                                        "GDB/MI hexadecimal escape exceeds byte range".into()
                                    );
                                }
                            }
                            if start == self.position {
                                return Err("Empty GDB/MI hexadecimal escape".into());
                            }
                            output.push(value as u8);
                        }
                        _ => return Err("Unknown GDB/MI escape".into()),
                    }
                }
                _ => output.push(byte),
            }
        }
    }
}

pub(super) fn quote(value: &str) -> String {
    let mut output = String::from("\"");
    for byte in value.bytes() {
        match byte {
            b'"' => output.push_str("\\\""),
            b'\\' => output.push_str("\\\\"),
            32..=126 => output.push(byte as char),
            _ => output.push_str(&format!("\\{byte:03o}")),
        }
    }
    output.push('"');
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlates_nested_and_repeated_list_results() {
        let Record::Result { token, class, data } =
            parse(b"42^done,stack=[frame={level=\"0\",addr=\"0x10\"},frame={level=\"1\"}]")
                .unwrap()
        else {
            panic!()
        };
        assert_eq!(token, Some(42));
        assert_eq!(class, "done");
        assert_eq!(data["stack"][0]["frame"]["addr"], "0x10");
        assert_eq!(data["stack"][1]["frame"]["level"], "1");
    }

    #[test]
    fn handles_async_and_c_escapes() {
        let Record::Async { kind, class, data } =
            parse(b"7*stopped,reason=\"signal-received\",name=\"a\\n\\e\\303\\251\\x21\"").unwrap()
        else {
            panic!()
        };
        assert_eq!(kind, '*');
        assert_eq!(class, "stopped");
        assert_eq!(data["name"], "a\n\x1b\u{00e9}!");
    }

    #[test]
    fn rejects_malformed_and_overdeep_records() {
        assert!(parse(b"1^done,memory=[{begin=\"0x1\"}").is_err());
        assert!(parse(b"2^done,x=\"\\777\"").is_err());
        let nested = format!("3^done,x={}\"x\"{}", "[".repeat(70), "]".repeat(70));
        assert!(parse(nested.as_bytes()).is_err());
    }

    #[test]
    fn quoting_prevents_protocol_line_injection() {
        assert_eq!(quote("a\n\"\\é"), "\"a\\012\\\"\\\\\\303\\251\"");
    }
}
