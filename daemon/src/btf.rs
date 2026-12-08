use std::fs;

use anyhow::{Context, Result, bail};
use fsward_common::Walk;

/// Where the running kernel describes its types. Every user may read it.
const VMLINUX: &str = "/sys/kernel/btf/vmlinux";

/// Kinds of BTF types that have members.
const STRUCT: u32 = 4;
const UNION: u32 = 5;

/// How many typedefs, qualifiers or anonymous members are followed before giving up.
const NESTING: u32 = 32;

/// The types of a little-endian BTF blob. aya reads BTF too, but keeps the members private.
///
/// `types` and `strings` are the two sections of the blob, and `at` is the position in `types` of
/// each type, by identifier minus one.
struct Btf<'a> {
    types: &'a [u8],
    strings: &'a [u8],
    at: Vec<usize>,
}

/// Reads the 32 bit number at a position.
fn word(bytes: &[u8], at: usize) -> Result<u32> {
    let four = bytes.get(at..at + 4).context("truncated BTF")?;
    Ok(u32::from_le_bytes(four.try_into()?))
}

/// Returns the kind of a type from its `info` word.
fn kind(info: u32) -> u32 {
    (info >> 24) & 0x1f
}

impl<'a> Btf<'a> {
    /// Finds the sections of a blob and where each of its types starts.
    ///
    /// # Errors
    ///
    /// Fails when the blob is not little-endian BTF, is truncated or has a type of unknown kind.
    fn parse(data: &'a [u8]) -> Result<Self> {
        if data.get(..2) != Some(&[0x9f, 0xeb]) {
            bail!("not a little-endian BTF blob");
        }
        let header = word(data, 4)? as usize;
        let section = |offset: usize, length: usize| -> Result<&'a [u8]> {
            let start = header + word(data, offset)? as usize;
            data.get(start..start + word(data, length)? as usize)
                .context("truncated BTF")
        };
        let (types, strings) = (section(8, 12)?, section(16, 20)?);

        let mut at = Vec::new();
        let mut next = 0;
        while next < types.len() {
            at.push(next);
            let info = word(types, next + 4)?;
            let members = (info & 0xffff) as usize;

            // Each type is 12 bytes, followed by what its kind adds.
            next += 12
                + match kind(info) {
                    1 | 14 | 17 => 4,
                    3 => 12,
                    STRUCT | UNION | 15 | 19 => 12 * members,
                    6 | 13 => 8 * members,
                    2 | 7..=12 | 16 | 18 => 0,
                    unknown => bail!("unknown BTF kind {unknown}"),
                };
        }
        Ok(Self { types, strings, at })
    }

    /// Returns the string at an offset of the string section, empty when there is none.
    fn name(&self, offset: u32) -> &[u8] {
        let rest = self.strings.get(offset as usize..).unwrap_or_default();
        rest.split(|&byte| byte == 0).next().unwrap_or_default()
    }

    /// Returns where a type starts. Identifier zero is `void`, which has no description.
    fn position(&self, id: u32) -> Result<usize> {
        let index = (id as usize).checked_sub(1).context("void BTF type")?;
        self.at.get(index).copied().context("unknown BTF type")
    }

    /// Follows typedefs, qualifiers and type tags to the type they name.
    fn resolve(&self, mut id: u32) -> Result<u32> {
        for _ in 0..NESTING {
            let at = self.position(id)?;
            match kind(word(self.types, at + 4)?) {
                8..=11 | 18 => id = word(self.types, at + 8)?,
                _ => return Ok(id),
            }
        }
        bail!("BTF type chain too long")
    }

    /// Returns the byte offset and the type of a member of a structure or a union, looking inside
    /// its anonymous members, or nothing when there is no such member.
    fn member(&self, id: u32, wanted: &str, depth: u32) -> Result<Option<(u32, u32)>> {
        if depth >= NESTING {
            bail!("BTF members nested too deeply");
        }
        let at = self.position(self.resolve(id)?)?;
        let info = word(self.types, at + 4)?;
        if !matches!(kind(info), STRUCT | UNION) {
            return Ok(None);
        }
        for index in 0..(info & 0xffff) as usize {
            let member = at + 12 + 12 * index;
            let name = self.name(word(self.types, member)?);
            let inner = word(self.types, member + 4)?;
            let mut bits = word(self.types, member + 8)?;

            // With this flag the high byte is the size of a bit field, not part of the offset.
            if info >> 31 == 1 {
                bits &= 0x00ff_ffff;
            }
            if name == wanted.as_bytes() {
                return Ok(Some((bits / 8, inner)));
            }
            if name.is_empty()
                && let Some((offset, found)) = self.member(inner, wanted, depth + 1)?
            {
                return Ok(Some((bits / 8 + offset, found)));
            }
        }
        Ok(None)
    }

    /// Returns the byte offset of a chain of members, such as `d_name` then `len`, from the start
    /// of a named structure.
    ///
    /// # Errors
    ///
    /// Fails when the structure or one of the members does not exist.
    fn offset(&self, structure: &str, chain: &[&str]) -> Result<u32> {
        let found = self.at.iter().position(|&at| {
            let defined = word(self.types, at + 4)
                .is_ok_and(|info| kind(info) == STRUCT && info & 0xffff > 0);
            defined
                && word(self.types, at).is_ok_and(|name| self.name(name) == structure.as_bytes())
        });
        let index = found.with_context(|| format!("the kernel has no struct {structure}"))?;

        // Identifiers start at one.
        let mut id = u32::try_from(index + 1)?;
        let mut total = 0;
        for wanted in chain {
            let (offset, inner) = self
                .member(id, wanted, 0)?
                .with_context(|| format!("struct {structure} has no member {wanted}"))?;
            total += offset;
            id = inner;
        }
        Ok(total)
    }
}

/// Finds in a BTF blob the offsets that the walk of the kernel program needs. The walk is left
/// disabled.
///
/// # Errors
///
/// Fails when the blob cannot be read as BTF, or misses a structure or a member.
fn walk(data: &[u8]) -> Result<Walk> {
    let btf = Btf::parse(data)?;
    Ok(Walk {
        enabled: 0,
        path_mnt: btf.offset("path", &["mnt"])?,
        path_dentry: btf.offset("path", &["dentry"])?,
        mnt_root: btf.offset("vfsmount", &["mnt_root"])?,
        dentry_parent: btf.offset("dentry", &["d_parent"])?,
        name_len: btf.offset("dentry", &["d_name", "len"])?,
        name_ptr: btf.offset("dentry", &["d_name", "name"])?,
        pad: 0,
    })
}

/// Reads from the running kernel the offsets that the walk of the kernel program needs.
///
/// # Errors
///
/// Fails when the kernel publishes no BTF, or when it misses a structure or a member.
pub fn running_kernel() -> Result<Walk> {
    let data = fs::read(VMLINUX).with_context(|| format!("cannot read {VMLINUX}"))?;
    walk(&data)
}

#[cfg(test)]
mod tests {
    use fsward_common::Walk;

    use super::{Btf, walk};

    /// Builds a blob type by type. Identifiers are given in order, starting at one.
    struct Blob {
        types: Vec<u8>,
        strings: Vec<u8>,
    }

    impl Blob {
        fn new() -> Self {
            Self {
                types: Vec::new(),
                strings: vec![0],
            }
        }

        fn string(&mut self, text: &str) -> u32 {
            if text.is_empty() {
                return 0;
            }
            let at = self.strings.len() as u32;
            self.strings.extend_from_slice(text.as_bytes());
            self.strings.push(0);
            at
        }

        fn words(&mut self, words: &[u32]) {
            for word in words {
                self.types.extend_from_slice(&word.to_le_bytes());
            }
        }

        /// Adds one type: its header, then the words that its kind puts after it.
        fn add(&mut self, name: &str, kind: u32, vlen: u32, size: u32, extra: &[u32]) {
            let name = self.string(name);
            self.words(&[name, (kind << 24) | vlen, size]);
            self.words(extra);
        }

        /// Adds a structure (kind 4) or a union (kind 5) with `(name, type, bit offset)` members.
        fn members(&mut self, name: &str, kind: u32, members: &[(&str, u32, u32)]) {
            let extra: Vec<u32> = members
                .iter()
                .flat_map(|&(member, id, bits)| [self.string(member), id, bits])
                .collect();
            self.add(name, kind, members.len() as u32, 64, &extra);
        }

        fn finish(self) -> Vec<u8> {
            let (types, strings) = (self.types.len() as u32, self.strings.len() as u32);
            let mut data = vec![0x9f, 0xeb, 1, 0];
            for word in [24, 0, types, types, strings] {
                data.extend_from_slice(&word.to_le_bytes());
            }
            data.extend(self.types);
            data.extend(self.strings);
            data
        }
    }

    /// A small kernel: one type of every kind to step over, then the structures of the walk.
    fn kernel() -> Vec<u8> {
        let mut blob = Blob::new();
        blob.add("int", 1, 0, 4, &[32]); // 1
        blob.add("", 2, 0, 1, &[]); // 2: pointer
        blob.add("", 3, 0, 0, &[1, 1, 8]); // 3: array
        blob.add("e", 6, 2, 4, &[0, 0, 0, 1]); // 4: enum
        blob.add("path", 7, 0, 0, &[]); // 5: forward declaration, not the definition
        blob.add("", 13, 1, 1, &[0, 1]); // 6: function prototype
        blob.add("f", 12, 1, 6, &[]); // 7: function
        blob.add("v", 14, 0, 1, &[1]); // 8: variable
        blob.add(".data", 15, 1, 4, &[8, 0, 4]); // 9: data section
        blob.add("float", 16, 0, 4, &[]); // 10
        blob.add("tag", 17, 0, 1, &[u32::MAX]); // 11: declaration tag
        blob.add("e64", 19, 1, 8, &[0, 1, 0]); // 12: 64 bit enum

        blob.members("path", 4, &[("mnt", 2, 0), ("dentry", 2, 64)]); // 13
        blob.members("vfsmount", 4, &[("mnt_root", 2, 0), ("mnt_flags", 1, 64)]); // 14
        blob.members("", 4, &[("hash", 1, 0), ("len", 1, 32)]); // 15
        blob.members("", 5, &[("", 15, 0), ("hash_len", 1, 0)]); // 16
        blob.members("qstr", 4, &[("", 16, 0), ("name", 2, 64)]); // 17
        blob.add("qstr_t", 8, 0, 17, &[]); // 18: typedef
        blob.add("", 10, 0, 18, &[]); // 19: const
        blob.members("dentry", 4, &[("d_parent", 2, 192), ("d_name", 19, 256)]); // 20
        blob.finish()
    }

    #[test]
    fn finds_the_offsets_of_the_walk() {
        let expected = Walk {
            enabled: 0,
            path_mnt: 0,
            path_dentry: 8,
            mnt_root: 0,
            dentry_parent: 24,
            name_len: 36,
            name_ptr: 40,
            pad: 0,
        };
        assert_eq!(walk(&kernel()).unwrap(), expected);
    }

    #[test]
    fn ignores_the_size_of_a_bit_field_in_an_offset() {
        let mut blob = Blob::new();
        let (name, member) = (blob.string("s"), blob.string("x"));
        blob.words(&[name, 0x8400_0001, 8, member, 0, 0x0300_0020]);
        let data = blob.finish();
        assert_eq!(Btf::parse(&data).unwrap().offset("s", &["x"]).unwrap(), 4);
    }

    #[test]
    fn says_what_is_missing() {
        let data = kernel();
        let btf = Btf::parse(&data).unwrap();
        let error = btf.offset("inode", &["i_ino"]).unwrap_err().to_string();
        assert_eq!(error, "the kernel has no struct inode");
        let error = btf.offset("path", &["name"]).unwrap_err().to_string();
        assert_eq!(error, "struct path has no member name");
    }

    #[test]
    fn refuses_what_is_not_a_whole_blob() {
        let data = kernel();
        assert!(walk(&[]).is_err());
        assert!(walk(b"ELF, not BTF").is_err());
        for length in [2, 10, 24, data.len() / 2, data.len() - 1] {
            assert!(walk(&data[..length]).is_err(), "{length}");
        }
    }

    #[test]
    fn refuses_an_unknown_kind_and_loops() {
        let mut unknown = Blob::new();
        unknown.add("new", 20, 0, 0, &[]);
        assert!(Btf::parse(&unknown.finish()).is_err());

        let mut looping = Blob::new();
        looping.add("a", 8, 0, 1, &[]);
        looping.members("s", 4, &[("", 2, 0), ("t", 1, 0)]);
        let data = looping.finish();
        let btf = Btf::parse(&data).unwrap();
        assert!(btf.offset("s", &["missing"]).is_err());
        assert!(btf.offset("s", &["t", "x"]).is_err());
    }
}
