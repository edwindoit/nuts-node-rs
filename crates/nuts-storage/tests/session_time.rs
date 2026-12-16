#![forbid(unsafe_code)]

use nuts_core::now;
use nuts_storage::Store;
use std::time::Duration;

#[tokio::test]
async fn sqlite_queued_expiry() {
    check_expiry(Store::memory().await.unwrap()).await;
}

#[tokio::test]
#[ignore = "requires an empty, disposable NUTS_TEST_DATABASE PostgreSQL database"]
async fn postgres_queued_expiry() {
    let store = Store::connect(&std::env::var("NUTS_TEST_DATABASE").unwrap(), 1)
        .await
        .unwrap();
    check_expiry(store).await;
}

async fn check_expiry(db: Store) {
    let namespace = nuts_core::random_token();
    let space = namespace.as_str();
    let boundary = now() + 2;
    for key in ["read", "consume", "update", "rotate"] {
        assert!(db.claim(space, key, &1, boundary).await.unwrap());
    }
    // Keep the only connection checked out until the sessions expire.
    // All operations are submitted while the handles are still live.
    let held = db.pool().acquire().await.unwrap();
    let (read, consumed, updated, rotated, claimed, ()) = tokio::join!(
        db.session::<i32>(space, "read"),
        db.take::<i32>(space, "consume"),
        db.transition(space, "update", &1, Some(&2)),
        db.rotate((space, "rotate", &1), (space, "code", &1), boundary + 30),
        db.claim(space, "nonce", &1, boundary),
        async {
            assert!(now() < boundary);
            while now() < boundary {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            drop(held);
        }
    );
    assert_eq!(read.unwrap(), None);
    assert_eq!(consumed.unwrap(), None);
    assert!(!updated.unwrap());
    assert!(!rotated.unwrap());
    assert!(claimed.is_err());
    assert_eq!(db.session::<i32>(space, "code").await.unwrap(), None);
}
