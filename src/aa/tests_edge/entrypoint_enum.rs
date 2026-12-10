//! Edge-case tests for the `EntryPoint` release value type: its pinned deployments, its
//! names, and the `Copy`/`Eq`/`Hash` identity the rest of the engine relies on.

use std::collections::HashSet;

use alloy::primitives::Address;

use crate::aa::EntryPoint;

/// The canonical singleton deployments, as lower-case hex.
const PINNED: [(EntryPoint, &str); 3] = [
    (
        EntryPoint::V07,
        "0x0000000071727de22e5e9d8baf0edac6f37da032",
    ),
    (
        EntryPoint::V08,
        "0x4337084d9e255ff0702461cf8895ce9e3b5ff108",
    ),
    (
        EntryPoint::V09,
        "0x433709009b8330fda32311df1c2afa402ed8d009",
    ),
];

#[test]
fn all_lists_each_release_once_in_order() {
    assert_eq!(EntryPoint::ALL.len(), 3);
    assert_eq!(
        EntryPoint::ALL,
        [EntryPoint::V07, EntryPoint::V08, EntryPoint::V09]
    );
}

#[test]
fn pinned_deployments_parse_and_round_trip_through_address_and_string() {
    for (entrypoint, lower) in PINNED {
        let parsed: Address = lower.parse().unwrap();
        assert_eq!(parsed, entrypoint.address(), "{}", entrypoint.label());
        assert!(
            !parsed.is_zero(),
            "{} must not be the zero address",
            entrypoint.label()
        );

        // `Debug` prints the raw, lower-case bytes; `Display` prints the EIP-55 checksum.
        assert_eq!(format!("{parsed:?}"), lower);
        let checksummed = parsed.to_string();
        assert_eq!(checksummed.to_ascii_lowercase(), lower);
        assert!(
            checksummed.chars().any(|c| c.is_ascii_uppercase()),
            "{checksummed} should carry checksum casing"
        );
        assert_eq!(checksummed.parse::<Address>().unwrap(), parsed);
        assert_eq!(EntryPoint::from_address(parsed), Some(entrypoint));
    }
}

#[test]
fn deployments_are_pairwise_distinct_in_value_and_bytes() {
    let addresses: [Address; 3] = EntryPoint::ALL.map(EntryPoint::address);
    let raw: HashSet<[u8; 20]> = addresses.iter().map(|a| a.into_array()).collect();
    assert_eq!(raw.len(), addresses.len());

    for (i, a) in addresses.iter().enumerate() {
        for b in &addresses[i + 1..] {
            assert_ne!(a, b);
            assert_ne!(a.into_array(), b.into_array());
            assert_ne!(a.as_slice(), b.as_slice());
        }
    }
}

#[test]
fn from_address_accepts_any_case() {
    for entrypoint in EntryPoint::ALL {
        let canonical = entrypoint.address();
        let checksummed = canonical.to_string();
        let lower = format!("{canonical:?}");
        let upper = format!("0x{}", &checksummed[2..].to_ascii_uppercase());

        for text in [checksummed, lower, upper] {
            let parsed: Address = text.parse().unwrap();
            assert_eq!(parsed, canonical, "{text}");
            assert_eq!(EntryPoint::from_address(parsed), Some(entrypoint), "{text}");
        }
    }
}

#[test]
fn addresses_one_byte_off_are_not_recognised() {
    for entrypoint in EntryPoint::ALL {
        let canonical = entrypoint.address();
        for (index, original) in canonical.as_slice().iter().enumerate() {
            let mut bytes = canonical.into_array();
            bytes[index] = *original ^ 1;
            let near = Address::from_slice(&bytes);
            assert_eq!(
                EntryPoint::from_address(near),
                None,
                "{} differed at byte {index}",
                entrypoint.label()
            );
        }
    }

    assert_eq!(EntryPoint::from_address(Address::repeat_byte(0xff)), None);

    // A real EntryPoint, but v0.6's layout is not modelled by this engine.
    let v06: Address = "0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789"
        .parse()
        .unwrap();
    assert!(!v06.is_zero());
    assert_eq!(EntryPoint::from_address(v06), None);
}

#[test]
fn labels_name_the_version_and_are_distinct() {
    let expected = [
        (EntryPoint::V07, "EntryPoint v0.7", "v0.7"),
        (EntryPoint::V08, "EntryPoint v0.8", "v0.8"),
        (EntryPoint::V09, "EntryPoint v0.9", "v0.9"),
    ];
    let mut labels = HashSet::new();
    for (entrypoint, label, version) in expected {
        assert_eq!(entrypoint.label(), label);
        assert!(entrypoint.label().contains(version));
        assert!(labels.insert(entrypoint.label()));
    }
    assert_eq!(labels.len(), EntryPoint::ALL.len());
}

#[test]
fn entrypoint_is_copy_eq_and_hashable() {
    fn assert_traits<T: Copy + Eq + std::hash::Hash>() {}
    assert_traits::<EntryPoint>();

    let mut set = HashSet::new();
    for entrypoint in EntryPoint::ALL {
        assert!(set.insert(entrypoint), "{entrypoint:?} should be new");

        let copy = entrypoint;
        assert_eq!(copy, entrypoint);
        assert!(!set.insert(copy), "a copy must hash and compare equal");
    }
    assert_eq!(set.len(), 3);
    assert!(EntryPoint::ALL.iter().all(|e| set.contains(e)));
}
