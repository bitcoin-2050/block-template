// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! JSON written straight into bytes, for the few kinds of values a template needs. No space, and no tree
//! of values built first.

/// Lowercase hexadecimal digits.
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Writes JSON into a byte buffer; the caller opens and closes every object and array.
#[derive(Debug, Default)]
pub struct JsonWriter {
    bytes: Vec<u8>,
    needs_comma: bool,
}

impl JsonWriter {
    /// A writer with room for `capacity_bytes`.
    #[must_use]
    pub fn with_capacity(capacity_bytes: usize) -> JsonWriter {
        JsonWriter {
            bytes: Vec::with_capacity(capacity_bytes),
            needs_comma: false,
        }
    }

    /// The bytes written.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// The bytes written so far.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn separate(&mut self) {
        if self.needs_comma {
            self.bytes.push(b',');
        }
        self.needs_comma = true;
    }

    /// `{`.
    pub fn begin_object(&mut self) {
        self.separate();
        self.bytes.push(b'{');
        self.needs_comma = false;
    }

    /// `}`.
    pub fn end_object(&mut self) {
        self.bytes.push(b'}');
        self.needs_comma = true;
    }

    /// `[`.
    pub fn begin_array(&mut self) {
        self.separate();
        self.bytes.push(b'[');
        self.needs_comma = false;
    }

    /// `]`.
    pub fn end_array(&mut self) {
        self.bytes.push(b']');
        self.needs_comma = true;
    }

    /// A member's name and its colon; the value follows.
    pub fn key(&mut self, name: &str) {
        self.separate();
        self.push_escaped(name);
        self.bytes.push(b':');
        self.needs_comma = false;
    }

    /// A string value.
    pub fn string(&mut self, value: &str) {
        self.separate();
        self.push_escaped(value);
    }

    /// An array of strings.
    pub fn string_array(&mut self, values: &[&str]) {
        self.begin_array();
        for value in values {
            self.string(value);
        }
        self.end_array();
    }

    /// An unsigned number.
    pub fn unsigned(&mut self, value: u64) {
        self.separate();
        self.bytes.extend_from_slice(value.to_string().as_bytes());
    }

    /// A signed number.
    pub fn signed(&mut self, value: i64) {
        self.separate();
        self.bytes.extend_from_slice(value.to_string().as_bytes());
    }

    /// `bytes` as a lowercase hexadecimal string.
    pub fn hex(&mut self, bytes: &[u8]) {
        self.separate();
        self.bytes.push(b'"');
        push_hex(&mut self.bytes, bytes.iter());
        self.bytes.push(b'"');
    }

    /// `bytes` reversed, as a lowercase hexadecimal string: how a hash is displayed.
    pub fn reversed_hex(&mut self, bytes: &[u8]) {
        self.separate();
        self.bytes.push(b'"');
        push_hex(&mut self.bytes, bytes.iter().rev());
        self.bytes.push(b'"');
    }

    /// A quoted string, its quotes, backslashes and control characters escaped (RFC 8259,
    /// section 7).
    fn push_escaped(&mut self, value: &str) {
        self.bytes.push(b'"');
        for character in value.chars() {
            match character {
                '"' => self.bytes.extend_from_slice(b"\\\""),
                '\\' => self.bytes.extend_from_slice(b"\\\\"),
                control if u32::from(control) < 0x20 => {
                    let escaped = format!("\\u{:04x}", u32::from(control));
                    self.bytes.extend_from_slice(escaped.as_bytes());
                }
                other => {
                    let mut encoded = [0_u8; 4];
                    self.bytes
                        .extend_from_slice(other.encode_utf8(&mut encoded).as_bytes());
                }
            }
        }
        self.bytes.push(b'"');
    }
}

fn push_hex<'byte>(output: &mut Vec<u8>, bytes: impl Iterator<Item = &'byte u8>) {
    for byte in bytes {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0f);
        output.push(HEX_DIGITS.get(high).copied().unwrap_or(b'0'));
        output.push(HEX_DIGITS.get(low).copied().unwrap_or(b'0'));
    }
}

/// `bytes` as a lowercase hexadecimal string.
#[must_use]
pub fn hex_string(bytes: &[u8]) -> String {
    let mut output = Vec::with_capacity(bytes.len().saturating_mul(2));
    push_hex(&mut output, bytes.iter());
    String::from_utf8(output).unwrap_or_default()
}

/// `bytes` reversed, as a lowercase hexadecimal string.
#[must_use]
pub fn reversed_hex_string(bytes: &[u8]) -> String {
    let mut output = Vec::with_capacity(bytes.len().saturating_mul(2));
    push_hex(&mut output, bytes.iter().rev());
    String::from_utf8(output).unwrap_or_default()
}
