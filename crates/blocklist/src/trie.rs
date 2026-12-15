//! Domain-suffix trie: matches a name or any parent domain on a label boundary.
//! Labels sit reversed in a byte arena; children are sorted for allocation-free binary search.

use crate::error::Result;
use crate::filter::snapshot::{Reader, invalid, push_u32};

/// Maximum DNS name length in presentation form, without the trailing dot.
const MAX_DOMAIN_LEN: usize = 253;
/// Maximum length of a single DNS label.
const MAX_LABEL_LEN: usize = 63;
/// Encoded node header: terminal flag (u8) plus child count (u32).
const NODE_HEADER_BYTES: usize = 5;
/// Encoded child: label_start (u32), node (u32), label_len (u8).
const CHILD_BYTES: usize = 9;

#[derive(Debug, Default)]
pub struct DomainTrie {
    nodes: Vec<Node>,
    labels: Vec<u8>,
    len: usize,
}

#[derive(Debug, Default)]
struct Node {
    terminal: bool,
    children: Vec<Child>,
}

#[derive(Debug)]
struct Child {
    label_start: u32,
    node: u32,
    label_len: u8,
}

impl DomainTrie {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a normalized lowercase ASCII domain.
    /// Returns true if newly inserted, false if duplicate or invalid (empty label, label > 63,
    /// total > 253, chars outside `a-z 0-9 - _`).
    pub fn insert(&mut self, domain: &str) -> bool {
        if !is_valid_domain(domain) {
            return false;
        }
        let nodes_needed = self
            .nodes
            .len()
            .saturating_add(domain.split('.').count() + 1);
        let fits = nodes_needed <= u32::MAX as usize
            && self.labels.len().saturating_add(domain.len()) <= u32::MAX as usize;
        if !fits {
            return false;
        }
        if self.nodes.is_empty() {
            self.nodes.push(Node::default());
        }

        let mut node_idx = 0u32;
        for label in domain.rsplit('.') {
            node_idx = match self.find_child(node_idx, label.as_bytes()) {
                Some(next) => next,
                None => self.add_child(node_idx, label.as_bytes()),
            };
        }
        let Some(node) = self.nodes.get_mut(node_idx as usize) else {
            return false;
        };
        if node.terminal {
            return false;
        }
        node.terminal = true;
        self.len += 1;
        true
    }

    /// True if `domain` or any parent suffix at a label boundary is in the trie.
    /// ASCII case-insensitive; tolerates one trailing dot; never allocates.
    pub fn contains(&self, domain: &str) -> bool {
        let domain = match domain.strip_suffix('.') {
            Some(stripped) => stripped,
            None => domain,
        };
        let mut node_idx = 0u32;
        for label in domain.rsplit('.') {
            let Some(next) = self.find_child(node_idx, label.as_bytes()) else {
                return false;
            };
            node_idx = next;
            if self
                .nodes
                .get(node_idx as usize)
                .is_some_and(|n| n.terminal)
            {
                return true;
            }
        }
        false
    }

    /// Number of unique stored domains.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Approximate heap bytes: node arena, child buffers and label arena.
    pub fn memory_bytes(&self) -> usize {
        let nodes = self.nodes.capacity() * size_of::<Node>();
        let children: usize = self
            .nodes
            .iter()
            .map(|node| node.children.capacity() * size_of::<Child>())
            .sum();
        nodes + children + self.labels.capacity()
    }

    /// Appends this trie to `out` in the crate-private snapshot format.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        // insert() bounds node and label counts to u32::MAX.
        push_u32(out, self.len as u32);
        push_u32(out, self.nodes.len() as u32);
        push_u32(out, self.labels.len() as u32);
        out.extend_from_slice(&self.labels);
        for node in &self.nodes {
            out.push(u8::from(node.terminal));
            push_u32(out, node.children.len() as u32);
            for child in &node.children {
                push_u32(out, child.label_start);
                push_u32(out, child.node);
                out.push(child.label_len);
            }
        }
    }

    /// Decodes and validates a trie from a snapshot reader.
    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self> {
        let len = reader.read_u32()? as usize;
        let node_count = reader.read_u32()? as usize;
        let label_count = reader.read_u32()? as usize;

        let labels = reader.read_bytes(label_count)?.to_vec();

        if node_count == 0 {
            if len != 0 || label_count != 0 {
                return Err(invalid("empty trie has non-zero counts"));
            }
            return Ok(Self::default());
        }
        if len == 0 || len > node_count {
            return Err(invalid("trie domain count out of range"));
        }
        let min_node_bytes = node_count
            .checked_mul(NODE_HEADER_BYTES)
            .ok_or_else(|| invalid("trie node count overflow"))?;
        if min_node_bytes > reader.remaining() {
            return Err(invalid("trie node count exceeds snapshot size"));
        }

        let mut nodes = Vec::with_capacity(node_count);
        let mut terminals = 0usize;
        for node_index in 0..node_count {
            let terminal = match reader.read_u8()? {
                0 => false,
                1 => true,
                _ => return Err(invalid("invalid trie terminal flag")),
            };
            if node_index == 0 && terminal {
                return Err(invalid("trie root cannot be terminal"));
            }
            if terminal {
                terminals += 1;
            }

            let child_count = reader.read_u32()? as usize;
            let min_child_bytes = child_count
                .checked_mul(CHILD_BYTES)
                .ok_or_else(|| invalid("trie child count overflow"))?;
            if min_child_bytes > reader.remaining() {
                return Err(invalid("trie child count exceeds snapshot size"));
            }

            let mut children = Vec::with_capacity(child_count);
            let mut previous: Option<&[u8]> = None;
            for _ in 0..child_count {
                let label_start_raw = reader.read_u32()?;
                let node_raw = reader.read_u32()?;
                let label_len = reader.read_u8()?;
                if node_raw == 0 || node_raw as usize >= node_count {
                    return Err(invalid("trie child node index out of range"));
                }
                let label = child_label_checked(&labels, label_start_raw as usize, label_len)?;
                if previous.is_some_and(|prev| prev >= label) {
                    return Err(invalid("trie children are not strictly sorted"));
                }
                previous = Some(label);
                children.push(Child {
                    label_start: label_start_raw,
                    node: node_raw,
                    label_len,
                });
            }
            nodes.push(Node { terminal, children });
        }
        if terminals != len {
            return Err(invalid("trie domain count does not match terminals"));
        }
        Ok(Self { nodes, labels, len })
    }

    /// Appends a new leaf node for `label` under `parent` and returns its index.
    fn add_child(&mut self, parent: u32, label: &[u8]) -> u32 {
        let label_start = self.labels.len() as u32;
        let label_len = label.len() as u8; // validated: 1..=MAX_LABEL_LEN
        self.labels.extend_from_slice(label);

        let new_idx = self.nodes.len() as u32;
        self.nodes.push(Node::default());

        let labels = &self.labels;
        let children = &mut self.nodes[parent as usize].children;
        let pos = children.partition_point(|child| child_label(labels, child) < label);
        children.insert(
            pos,
            Child {
                label_start,
                node: new_idx,
                label_len,
            },
        );
        new_idx
    }

    /// Finds a child by label, comparing ASCII case-insensitively without allocating.
    fn find_child(&self, node_idx: u32, label: &[u8]) -> Option<u32> {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return None;
        }
        let mut lowered = [0u8; MAX_LABEL_LEN];
        for (dst, src) in lowered.iter_mut().zip(label) {
            *dst = src.to_ascii_lowercase();
        }
        let needle = lowered.get(..label.len())?;
        let children = &self.nodes.get(node_idx as usize)?.children;
        let pos = children
            .binary_search_by(|child| child_label(&self.labels, child).cmp(needle))
            .ok()?;
        children.get(pos).map(|child| child.node)
    }
}

fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > MAX_DOMAIN_LEN {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_LEN
            && label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
    })
}

fn child_label<'a>(labels: &'a [u8], child: &Child) -> &'a [u8] {
    let start = child.label_start as usize;
    let end = start + usize::from(child.label_len);
    &labels[start..end]
}

fn child_label_checked(labels: &[u8], start: usize, len: u8) -> Result<&[u8]> {
    let len_usize = usize::from(len);
    if len_usize == 0 || len_usize > MAX_LABEL_LEN {
        return Err(invalid("trie child label length out of range"));
    }
    let end = start
        .checked_add(len_usize)
        .ok_or_else(|| invalid("trie child label range overflow"))?;
    let label = labels
        .get(start..end)
        .ok_or_else(|| invalid("trie child label range out of bounds"))?;
    let valid = label
        .iter()
        .all(|&b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'));
    if !valid {
        return Err(invalid("trie child label contains invalid bytes"));
    }
    Ok(label)
}

#[cfg(test)]
mod tests;
