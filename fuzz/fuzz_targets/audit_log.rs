#![no_main]

use libfuzzer_sys::fuzz_target;
use pqfoundry_ceremony::audit::AuditLog;

fuzz_target!(|data: &[u8]| {
    let mut log = AuditLog::new();
    let mut offset = 0_usize;
    while offset < data.len() {
        let end = offset.saturating_add(16).min(data.len());
        let chunk = match data.get(offset..end) {
            Some(chunk) => chunk,
            None => break,
        };
        if log.append(chunk).is_err() {
            break;
        }
        assert!(
            log.verify().is_ok(),
            "the chain must verify after every append"
        );
        offset = end;
    }
    assert!(log.verify().is_ok());
});
