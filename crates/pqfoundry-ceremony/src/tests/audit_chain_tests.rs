//! Audit hash-chain tests.

use crate::audit::{AuditLog, GENESIS_DIGEST};
use crate::error::ErrorCode;

#[test]
fn chain_is_deterministic_and_verifiable() -> crate::Result<()> {
    let mut log = AuditLog::new();
    assert!(log.is_empty());
    assert_eq!(log.digest(), GENESIS_DIGEST);
    let first = log.append(b"first")?;
    assert_eq!(log.digest(), first);
    let second = log.append(b"second")?;
    assert_eq!(log.digest(), second);
    assert_ne!(first, second);
    assert_eq!(log.len(), 2);
    assert_eq!(log.verify(), Ok(()));

    let mut other = AuditLog::new();
    other.append(b"first")?;
    other.append(b"second")?;
    assert_eq!(log.entries(), other.entries());
    Ok(())
}

#[test]
fn different_history_orders_have_different_digests() -> crate::Result<()> {
    let mut log = AuditLog::new();
    log.append(b"a")?;
    log.append(b"b")?;
    log.append(b"c")?;
    assert_eq!(log.verify(), Ok(()));

    let mut reordered = AuditLog::new();
    reordered.append(b"b")?;
    reordered.append(b"a")?;
    reordered.append(b"c")?;
    assert_eq!(
        reordered.verify(),
        Ok(()),
        "a different order is still a valid chain"
    );
    assert_ne!(reordered.digest(), log.digest());

    let mut truncated = AuditLog::new();
    truncated.append(b"a")?;
    assert_eq!(truncated.verify(), Ok(()));
    assert_ne!(truncated.digest(), log.digest());
    Ok(())
}

#[test]
fn tampered_payload_is_detected() -> crate::Result<()> {
    let mut log = AuditLog::new();
    log.append(b"one")?;
    log.append(b"two")?;
    log.append(b"three")?;
    log.tamper_payload(1, b"TWO")?;
    assert_eq!(
        log.verify().map_err(|error| error.code()),
        Err(ErrorCode::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn tampered_link_is_detected() -> crate::Result<()> {
    let mut log = AuditLog::new();
    log.append(b"one")?;
    log.append(b"two")?;
    log.tamper_previous(1, [0xAB; 32])?;
    assert!(log.verify().is_err());
    Ok(())
}
