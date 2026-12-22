use proptest::prelude::*;

use super::*;

fn cell(group: u8, key: &str) -> Cell {
    let mut id = [0; 16];
    id[0] = group;
    Cell {
        group: id,
        dimension: "list",
        key: key.to_owned(),
    }
}

proptest! {
    /// No row of a result stands for fewer than `threshold` people: kept
    /// rows' cells reach it, and each `other` row's folded cells together
    /// do.
    #[test]
    fn no_cell_under_the_threshold_is_returned(
        threshold in 3u8..=8,
        cells in proptest::collection::vec((0u8..4, 0u8..6, any::<u64>(), 0i64..1_000), 1..40),
    ) {
        let mut owners = HashMap::new();
        let mut rows = Vec::new();
        for (group, key, bits, value) in &cells {
            let cell = cell(*group, &format!("l{key}"));
            *owners.entry(cell.clone()).or_insert(0u64) |= bits;
            rows.push(OutRow {
                keys: vec![hex(&cell.group), cell.key.clone()],
                cell,
                also: None,
                values: vec![*value],
            });
        }
        let (kept, _) = suppress(rows.clone(), &owners, threshold, &[0, 1], &[Combine::Sum]);
        for row in &kept {
            if row.cell.dimension == "other" {
                let union = rows
                    .iter()
                    .filter(|candidate| owners[&candidate.cell].count_ones() < u32::from(threshold))
                    .filter(|candidate| {
                        candidate.keys.iter().zip(&row.keys).all(|(a, b)| b == OTHER || a == b)
                    })
                    .fold(0u64, |bits, candidate| bits | owners[&candidate.cell]);
                prop_assert!(union.count_ones() >= u32::from(threshold));
            } else {
                prop_assert!(owners[&row.cell].count_ones() >= u32::from(threshold));
            }
        }
        // Nothing is invented: kept rows sum to at most the input.
        let total: i64 = rows.iter().map(|row| row.values[0]).sum();
        let shown: i64 = kept.iter().map(|row| row.values[0]).sum();
        prop_assert!(shown <= total);
    }
}

#[test]
fn four_devices_of_one_owner_are_one_person() {
    // Four devices of one person and one of another all report: the
    // person's bucket is one bit whatever the device count.
    let mut owners = HashMap::new();
    owners.insert(cell(1, "ads"), 0b11);
    let rows = vec![OutRow {
        keys: vec!["g".into(), "ads".into()],
        cell: cell(1, "ads"),
        also: None,
        values: vec![5],
    }];
    let (kept, suppressed) = suppress(rows, &owners, 5, &[0, 1], &[Combine::Sum]);
    assert_eq!(kept, Vec::new());
    assert_eq!(suppressed, 1);
}

#[test]
fn small_cells_fold_into_other_when_together_they_pass() {
    let mut owners = HashMap::new();
    owners.insert(cell(1, "a"), 0b0000_0111);
    owners.insert(cell(1, "b"), 0b0011_1000);
    owners.insert(cell(1, "c"), 0b1_1111_0000_0000);
    let row = |key: &str, value| OutRow {
        keys: vec!["g".into(), key.into()],
        cell: cell(1, key),
        also: None,
        values: vec![value],
    };
    let rows = vec![row("a", 1), row("b", 2), row("c", 3)];
    let (kept, suppressed) = suppress(rows, &owners, 5, &[1], &[Combine::Sum]);
    assert_eq!(suppressed, 2);
    assert_eq!(kept.len(), 2);
    let other = kept.iter().find(|row| row.keys[1] == OTHER).unwrap();
    assert_eq!(other.values, vec![3]);
}

/// A domain row split by list passes only when its list's own people reach
/// `k` too: a list one person hit cannot ride on a popular domain.
#[test]
fn a_second_cell_under_its_threshold_suppresses_the_row() {
    let lonely = cell(1, "lonely");
    let owners = HashMap::from([(cell(1, "ads"), 0b111), (lonely.clone(), 0b1)]);
    let row = |also: Option<(Cell, u8)>| OutRow {
        keys: vec!["ads".into(), "lonely".into()],
        cell: cell(1, "ads"),
        also,
        values: vec![4],
    };
    // The row folds into `other` (the domain's three people back it), so
    // the lonely list is never named.
    let (kept, suppressed) = suppress(
        vec![row(Some((lonely, 5)))],
        &owners,
        3,
        &[1],
        &[Combine::Sum],
    );
    assert_eq!(suppressed, 1);
    assert!(kept.iter().all(|row| row.keys[1] == OTHER), "{kept:?}");
    let (kept, _) = suppress(vec![row(None)], &owners, 3, &[0, 1], &[Combine::Sum]);
    assert_eq!(kept.len(), 1);
}

#[test]
fn csv_quotes_and_labels() {
    use acequia_core::control::admin::{AnalyticsRow, Column};
    let columns = vec![
        Column {
            name: "list".into(),
            kind: "id".into(),
        },
        Column {
            name: "blocked".into(),
            kind: "count".into(),
        },
    ];
    let rows = vec![AnalyticsRow {
        keys: vec!["a1".into()],
        values: vec![7],
    }];
    let labels = HashMap::from([(
        "a1".to_owned(),
        "https://x.example (hosts), \"big\"".to_owned(),
    )]);
    assert_eq!(
        csv(&columns, &rows, &labels),
        "list,list_label,blocked\na1,\"https://x.example (hosts), \"\"big\"\"\",7\n"
    );
}
