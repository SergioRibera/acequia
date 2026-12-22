//! Versioned headers of acequia's files: every state and key file starts
//! with `acequia-<kind> v<N>` followed by a newline or a space. A reader
//! that finds its own kind at a higher version knows a newer acequia wrote
//! the file and refuses it (and never writes over it) instead of calling it
//! malformed (docs/compatibility.md).

/// The version `bytes` declare when they start with the header `ours`
/// (`acequia-<kind> v<N>` and a newline or a space) at a higher version.
/// `None` for this version, an older one, another kind or anything else.
#[must_use]
pub fn newer_version(ours: &[u8], bytes: &[u8]) -> Option<u32> {
    let at = ours.windows(2).rposition(|pair| pair == b" v")? + 2;
    let (prefix, own) = ours.split_at(at);
    let found = leading_number(bytes.strip_prefix(prefix)?)?;
    (found > leading_number(own)?).then_some(found)
}

fn leading_number(text: &[u8]) -> Option<u32> {
    let digits = text.iter().take_while(|byte| byte.is_ascii_digit()).count();
    let digits = text.get(..digits).filter(|digits| !digits.is_empty())?;
    std::str::from_utf8(digits).ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_higher_versions_of_the_same_kind_are_newer() {
        let ours = b"acequia-identity v1\n";
        assert_eq!(newer_version(ours, b"acequia-identity v2\nbody"), Some(2));
        assert_eq!(newer_version(ours, b"acequia-identity v12\n"), Some(12));
        assert_eq!(newer_version(ours, b"acequia-identity v1\nbody"), None);
        assert_eq!(newer_version(ours, b"acequia-identity v0\n"), None);
        assert_eq!(newer_version(ours, b"acequia-netmap v2\n"), None);
        assert_eq!(newer_version(ours, b"acequia-identity vx\n"), None);
        assert_eq!(newer_version(ours, b""), None);
        let key = b"acequia-device-key v1 ";
        assert_eq!(newer_version(key, b"acequia-device-key v3 00ff\n"), Some(3));
        assert_eq!(newer_version(key, b"acequia-device-key v1 00ff\n"), None);
    }
}
