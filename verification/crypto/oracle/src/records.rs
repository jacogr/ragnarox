// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared parsing for the manual trial and its separate diagnostics.

pub struct Row<'a> {
    pub key: &'a [u8; 32],
    pub sig: &'a [u8; 64],
    pub msg: &'a [u8],
}

// Borrow raw records without caching any prepared signature or key.
pub fn parse(mut bytes: &[u8]) -> Vec<Row<'_>> {
    let mut rows = Vec::new();
    // Require complete records through the final byte of the authenticated file.
    while !bytes.is_empty() {
        let (header, rest) = bytes.split_at(100);
        let len = u32::from_le_bytes(header[96..].try_into().unwrap()) as usize;
        let (msg, tail) = rest.split_at(len);
        rows.push(Row {
            key: header[..32].try_into().unwrap(),
            sig: header[32..96].try_into().unwrap(),
            msg,
        });
        bytes = tail;
    }
    assert!(!rows.is_empty());
    rows
}
