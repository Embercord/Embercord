use super::*;

#[repr(C, align(8))]
struct Row([u8; RECORD_BYTES]);

fn row(provider: &'static [u8], revoked: u8, activity: u8) -> Row {
    let mut row = Row([0; RECORD_BYTES]);
    row.0[0x38..0x40].copy_from_slice(&(provider.as_ptr() as usize).to_le_bytes());
    row.0[0x40..0x48].copy_from_slice(&provider.len().to_le_bytes());
    row.0[0xc1] = revoked;
    row.0[0xc3] = activity;
    row
}

fn snapshot(rows: &[Row], ready: u8, capacity: usize) -> Option<Option<bool>> {
    let list = [capacity, rows.as_ptr() as usize, rows.len()];
    let mut state = [0_usize; (CONNECTIONS + 0xe0) / 8];
    let connections = &mut state[CONNECTIONS / 8..];
    connections[0x78 / 8] = std::ptr::from_ref(&ready) as usize;
    connections[0x80 / 8] = 1;
    connections[0xd0 / 8] = list.as_ptr() as usize;
    connections[0xd8 / 8] = 1;
    Some(spotify_row(state.as_ptr() as usize)?.map(|(_, activity)| activity))
}

#[test]
fn reads_only_the_unique_properly_initialized_spotify_row() {
    let rows = [
        row(b"youtube", 2, 2),
        row(b"spotify", 1, 2),
        row(b"spotify", 0, 1),
    ];
    assert_eq!(snapshot(&rows, 1, rows.len()), Some(Some(true)));
    assert!(matches!(snapshot(&rows[..2], 1, rows.len()), Some(None)));
    assert!(matches!(snapshot(&[], 1, 0), Some(None)));
    assert!(matches!(
        snapshot(&[row(b"spotify", 0, 0), row(b"spotify", 0, 1)], 1, 2),
        Some(None)
    ));
}

#[test]
fn refuses_missing_loading_and_invalid_native_values() {
    let rows = [row(b"spotify", 0, 1)];
    assert!(snapshot(&rows, 0, 1).is_none());
    assert!(snapshot(&rows, 1, usize::MAX).is_none());
    assert!(snapshot(&rows, 1, 0).is_none());
    assert!(snapshot(&[row(b"spotify", 2, 1)], 1, 1).is_none());
    assert!(snapshot(&[row(b"spotify", 0, 2)], 1, 1).is_none());
}
