//! Private, versioned binary snapshot encoding for [`super::Engine`].
//!
//! Layout (all integers little-endian):
//!   magic `FERSBLK\0` (8 bytes), format version (u8), `bad_regex` count (u64),
//!   block trie, allow trie, block pattern sources, allow pattern sources.
//! Each trie is: domain count (u32), node count (u32), label arena length
//! (u32), label bytes, then per node a terminal flag (u8), child count (u32),
//! and per child `label_start` (u32), `node` (u32), `label_len` (u8).
//! Each pattern list is a count (u64) followed by length-prefixed (u64) UTF-8
//! sources; regexes are recompiled through [`super::compile`] on restore.
//!
//! Untrusted bytes are validated before every allocation and index so corrupt
//! input returns [`crate::error::Error::InvalidSnapshot`] without panicking.

use crate::error::{Error, Result};
use crate::trie::DomainTrie;

use super::{Engine, PatternSet, compile};

const MAGIC: &[u8; 8] = b"FERSBLK\0";
const FORMAT_VERSION: u8 = 1;
/// Smallest encoded pattern: its u64 source length and no bytes.
const MIN_PATTERN_BYTES: usize = 8;

pub(crate) fn invalid(message: impl Into<String>) -> Error {
    Error::InvalidSnapshot(message.into())
}

pub(crate) fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(crate) fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Bounds-checked cursor over an untrusted snapshot slice.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pos == self.bytes.len()
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8> {
        let byte = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| invalid("unexpected end of snapshot"))?;
        self.pos += 1;
        Ok(byte)
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32> {
        let raw = self.read_bytes(4)?;
        let bytes: [u8; 4] = raw
            .try_into()
            .map_err(|_| invalid("short u32 field in snapshot"))?;
        Ok(u32::from_le_bytes(bytes))
    }

    pub(crate) fn read_u64(&mut self) -> Result<u64> {
        let raw = self.read_bytes(8)?;
        let bytes: [u8; 8] = raw
            .try_into()
            .map_err(|_| invalid("short u64 field in snapshot"))?;
        Ok(u64::from_le_bytes(bytes))
    }

    pub(crate) fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| invalid("length overflow in snapshot"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| invalid("snapshot truncated"))?;
        self.pos = end;
        Ok(slice)
    }
}

fn read_len(reader: &mut Reader<'_>, what: &str) -> Result<usize> {
    let raw = reader.read_u64()?;
    usize::try_from(raw).map_err(|_| invalid(format!("{what} does not fit in usize")))
}

fn encode_patterns(patterns: &PatternSet, out: &mut Vec<u8>) {
    push_u64(out, patterns.sources.len() as u64);
    for source in &patterns.sources {
        push_u64(out, source.len() as u64);
        out.extend_from_slice(source.as_bytes());
    }
}

fn decode_patterns(reader: &mut Reader<'_>) -> Result<PatternSet> {
    let count = read_len(reader, "pattern count")?;
    let minimum = count
        .checked_mul(MIN_PATTERN_BYTES)
        .ok_or_else(|| invalid("pattern count overflow"))?;
    if minimum > reader.remaining() {
        return Err(invalid("pattern count exceeds snapshot size"));
    }

    let mut patterns = PatternSet::default();
    patterns.sources.reserve(count);
    for _ in 0..count {
        let len = read_len(reader, "pattern length")?;
        let bytes = reader.read_bytes(len)?;
        let source = std::str::from_utf8(bytes)
            .map_err(|_| invalid("pattern source is not UTF-8"))?
            .to_owned();
        compile(&source).ok_or_else(|| invalid("pattern source failed to compile"))?;
        patterns.sources.push(source);
    }
    patterns
        .rebuild()
        .map_err(|err| invalid(format!("pattern set failed to compile: {err}")))?;
    Ok(patterns)
}

pub(super) fn encode(engine: &Engine) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(FORMAT_VERSION);
    push_u64(&mut out, engine.bad_regex as u64);
    engine.block.encode(&mut out);
    engine.allow.encode(&mut out);
    encode_patterns(&engine.block_patterns, &mut out);
    encode_patterns(&engine.allow_patterns, &mut out);
    out
}

pub(super) fn decode(bytes: &[u8]) -> Result<Engine> {
    let mut reader = Reader::new(bytes);
    if reader.read_bytes(MAGIC.len())? != MAGIC.as_slice() {
        return Err(invalid("bad snapshot magic"));
    }
    let version = reader.read_u8()?;
    if version != FORMAT_VERSION {
        return Err(invalid(format!("unsupported snapshot version {version}")));
    }
    let bad_regex = read_len(&mut reader, "bad regex count")?;
    let block = DomainTrie::decode(&mut reader)?;
    let allow = DomainTrie::decode(&mut reader)?;
    let block_patterns = decode_patterns(&mut reader)?;
    let allow_patterns = decode_patterns(&mut reader)?;
    if !reader.is_empty() {
        return Err(invalid("trailing bytes in snapshot"));
    }
    Ok(Engine {
        block,
        allow,
        block_patterns,
        allow_patterns,
        bad_regex,
    })
}
