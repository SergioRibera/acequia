//! What a device is, for the inventory domain (ENR-5): the operating
//! system's family and major version, the form factor, the architecture,
//! the client's version and the product, from the platform facts the
//! diagnostics report already gathers. No model, name, serial or other
//! identifier of the device.

use acequia_core::control::analytics::{
    ARCH_LEN_MAX, InventoryFacts, OS_ANDROID, OS_IOS, OS_LINUX, OS_MACOS, OS_OTHER, OS_WINDOWS,
    VERSION_LEN_MAX,
};
use acequia_ipc::diagnostics::PlatformInfo;

/// Keeps the characters a report may carry, at most `max` of them.
fn token(text: &str, max: usize) -> String {
    text.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
        .take(max)
        .collect()
}

/// The facts of this device: `platform` as the host knows it, the
/// `product` and `form` codes of the build.
#[must_use]
pub fn inventory_facts(platform: &PlatformInfo, product: u8, form: u8) -> InventoryFacts {
    let os = match platform.os.to_ascii_lowercase().as_str() {
        "linux" => OS_LINUX,
        "macos" | "darwin" => OS_MACOS,
        "windows" => OS_WINDOWS,
        "android" => OS_ANDROID,
        "ios" => OS_IOS,
        _ => OS_OTHER,
    };
    let os_major = platform
        .os_version
        .as_deref()
        .and_then(|version| {
            let digits: String = version
                .trim()
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(char::is_ascii_digit)
                .collect();
            digits.parse().ok()
        })
        .unwrap_or(0);
    InventoryFacts {
        os,
        os_major,
        form,
        arch: token(&platform.arch, ARCH_LEN_MAX),
        client_version: token(env!("CARGO_PKG_VERSION"), VERSION_LEN_MAX),
        product,
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::control::analytics::{FORM_PHONE, PRODUCT_MOBILE};

    use super::*;

    #[test]
    fn platforms_become_coarse_facts() {
        let platform = PlatformInfo {
            os: "android".to_owned(),
            os_version: Some("14 (UP1A.231005)".to_owned()),
            arch: "aarch64".to_owned(),
            details: Vec::new(),
        };
        let facts = inventory_facts(&platform, PRODUCT_MOBILE, FORM_PHONE);
        assert_eq!(facts.os, OS_ANDROID);
        assert_eq!(facts.os_major, 14);
        assert_eq!(facts.arch, "aarch64");
        assert_eq!(facts.form, FORM_PHONE);
        assert_eq!(facts.client_version, env!("CARGO_PKG_VERSION"));
        let odd = PlatformInfo {
            os: "plan9".to_owned(),
            os_version: None,
            arch: "x86 64 (weird)".to_owned(),
            details: Vec::new(),
        };
        let facts = inventory_facts(&odd, 0, 0);
        assert_eq!((facts.os, facts.os_major), (OS_OTHER, 0));
        assert_eq!(facts.arch, "x8664weird");
    }
}
