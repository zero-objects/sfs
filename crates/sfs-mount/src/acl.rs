//! POSIX ACLs, in the form of the extended attributes `system.posix_acl_access`
//! and `system.posix_acl_default`.
//!
//! With `FUSE_POSIX_ACL` the kernel enforces the ACLs of a mount, and leaves to
//! the file system what ext4 and the sfs kernel driver do on their own: the
//! permission bits follow the access ACL, the access ACL follows `chmod`, and a
//! new entry takes over the default ACL of its directory.
//!
//! The value is the one of Linux: the version 2 as `u32`, then one entry of
//! tag (`u16`), permissions (`u16`) and id (`u32`) each, little-endian.

#![forbid(unsafe_code)]

/// The attribute with the ACL that decides on access to an entry.
pub const ACCESS: &str = "system.posix_acl_access";
/// The attribute of a directory with the ACL for its new entries.
pub const DEFAULT: &str = "system.posix_acl_default";

const VERSION: u32 = 2;
const USER_OBJ: u16 = 0x01;
const USER: u16 = 0x02;
const GROUP_OBJ: u16 = 0x04;
const GROUP: u16 = 0x08;
const MASK: u16 = 0x10;
const OTHER: u16 = 0x20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    tag: u16,
    perm: u16,
    id: u32,
}

/// A valid ACL: entries by ascending tag; the owner, the owning group and
/// "other" once each; a mask when there are entries for named users or groups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acl(Vec<Entry>);

impl Acl {
    /// Reads the value of an attribute; `None` when it is no valid ACL.
    pub fn parse(value: &[u8]) -> Option<Self> {
        let (version, rest) = value.split_first_chunk::<4>()?;
        if u32::from_le_bytes(*version) != VERSION || rest.len() % 8 != 0 {
            return None;
        }
        let entries: Vec<Entry> = rest
            .chunks_exact(8)
            .map(|e| Entry {
                tag: u16::from_le_bytes([e[0], e[1]]),
                perm: u16::from_le_bytes([e[2], e[3]]),
                id: u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
            })
            .collect();
        let count = |tag| entries.iter().filter(|e| e.tag == tag).count();
        let named = count(USER) + count(GROUP);
        let known = [USER_OBJ, GROUP_OBJ, OTHER, MASK].map(count);
        let valid = matches!(known, [1, 1, 1, 0 | 1])
            && (named == 0 || known[3] == 1)
            && known.iter().sum::<usize>() + named == entries.len()
            && entries.iter().all(|e| e.perm <= 7)
            && entries.is_sorted_by_key(|e| e.tag);
        valid.then_some(Acl(entries))
    }

    /// The value for the attribute.
    pub fn encode(&self) -> Vec<u8> {
        let mut value = VERSION.to_le_bytes().to_vec();
        for e in &self.0 {
            value.extend_from_slice(&e.tag.to_le_bytes());
            value.extend_from_slice(&e.perm.to_le_bytes());
            value.extend_from_slice(&e.id.to_le_bytes());
        }
        value
    }

    /// Whether the ACL says no more than the nine permission bits.
    pub fn is_minimal(&self) -> bool {
        !self.0.iter().any(|e| e.tag == MASK)
    }

    /// The entries behind the permission bits, with the position of the bits.
    /// Those of the group are the mask when there is one.
    fn classes(&mut self) -> impl Iterator<Item = (&mut Entry, u32)> {
        let group = if self.is_minimal() { GROUP_OBJ } else { MASK };
        self.0.iter_mut().filter_map(move |e| match e.tag {
            USER_OBJ => Some((e, 6)),
            OTHER => Some((e, 0)),
            tag if tag == group => Some((e, 3)),
            _ => None,
        })
    }

    /// `mode` with the permission bits of this ACL.
    pub fn mode(&self, mode: u32) -> u32 {
        let bits = self.clone().classes().fold(0, |bits, (e, at)| bits | (u32::from(e.perm) << at));
        (mode & !0o777) | bits
    }

    /// Takes over the permission bits of `mode`, as `chmod` does.
    pub fn chmod(&mut self, mode: u32) {
        for (e, at) in self.classes() {
            e.perm = ((mode >> at) & 7) as u16;
        }
    }

    /// Turns the default ACL of a directory into the access ACL of an entry
    /// that is created in it with `mode`, and returns the mode of the entry.
    pub fn inherit(&mut self, mode: u32) -> u32 {
        for (e, at) in self.classes() {
            e.perm &= ((mode >> at) & 7) as u16;
        }
        self.mode(mode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: u32 = u32::MAX;

    fn value(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        Acl(entries.iter().map(|&(tag, perm, id)| Entry { tag, perm, id }).collect()).encode()
    }

    #[test]
    fn a_valid_value_is_read_and_written_unchanged() {
        let named = value(&[
            (USER_OBJ, 6, NONE),
            (USER, 7, 1234),
            (GROUP_OBJ, 5, NONE),
            (GROUP, 4, 99),
            (MASK, 5, NONE),
            (OTHER, 0, NONE),
        ]);
        let minimal = value(&[(USER_OBJ, 6, NONE), (GROUP_OBJ, 4, NONE), (OTHER, 4, NONE)]);
        for (v, is_minimal, mode) in [(&named, false, 0o100_650), (&minimal, true, 0o100_644)] {
            let acl = Acl::parse(v).unwrap();
            assert_eq!(&acl.encode(), v);
            assert_eq!(acl.is_minimal(), is_minimal);
            assert_eq!(acl.mode(0o100_777), mode);
        }
    }

    #[test]
    fn an_invalid_value_is_refused() {
        let (u, g, o) = ((USER_OBJ, 6, NONE), (GROUP_OBJ, 4, NONE), (OTHER, 4, NONE));
        for entries in [
            &[][..],
            &[u, g],
            &[g, u, o],
            &[u, u, g, o],
            &[u, (USER, 7, 1), g, o],
            &[(USER_OBJ, 8, NONE), g, o],
            &[u, g, o, (0x40, 7, NONE)],
        ] {
            assert_eq!(Acl::parse(&value(entries)), None, "{entries:?}");
        }
        let good = value(&[u, g, o]);
        assert_eq!(Acl::parse(&good[..good.len() - 1]), None);
        assert_eq!(Acl::parse(&[&[1][..], &good[1..]].concat()), None);
        assert_eq!(Acl::parse(b""), None);
    }

    /// The group bits of the mode are the mask; the owning group keeps its own.
    #[test]
    fn chmod_and_inheritance_act_on_the_mask() {
        let v = value(&[
            (USER_OBJ, 7, NONE),
            (USER, 7, 1234),
            (GROUP_OBJ, 5, NONE),
            (MASK, 7, NONE),
            (OTHER, 5, NONE),
        ]);
        let mut acl = Acl::parse(&v).unwrap();
        acl.chmod(0o100_640);
        let perms: Vec<u16> = acl.0.iter().map(|e| e.perm).collect();
        assert_eq!(perms, [6, 7, 5, 4, 0]);

        let mut acl = Acl::parse(&v).unwrap();
        assert_eq!(acl.inherit(0o100_666), 0o100_664);
        let perms: Vec<u16> = acl.0.iter().map(|e| e.perm).collect();
        assert_eq!(perms, [6, 7, 5, 6, 4]);
    }
}
