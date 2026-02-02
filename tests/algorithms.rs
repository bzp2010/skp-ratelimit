//! Integration tests for rate limiting algorithms.

use skp_ratelimit::{Algorithm, MemoryStorage, Quota, GCRA};

#[tokio::test]
async fn test_gcra_basic_rate_limiting() {
    let storage = MemoryStorage::new();
    let algorithm = GCRA::new();
    let quota = Quota::per_second(5).with_burst(5);

    // First 5 requests should be allowed (burst)
    for i in 1..=5 {
        let decision = algorithm
            .check_and_record(&storage, "test:user", &quota, 1)
            .await
            .unwrap();
        assert!(
            decision.is_allowed(),
            "Request {} should be allowed (burst)",
            i
        );
    }

    // 6th request should be denied
    let decision = algorithm
        .check_and_record(&storage, "test:user", &quota, 1)
        .await
        .unwrap();
    assert!(decision.is_denied(), "6th request should be denied");
    assert!(
        decision.info().retry_after.is_some(),
        "Should have retry_after"
    );
}

#[tokio::test]
async fn test_separate_keys_independent() {
    let storage = MemoryStorage::new();
    let algorithm = GCRA::new();
    let quota = Quota::per_second(2).with_burst(2);

    // Exhaust quota for user1
    for _ in 0..2 {
        algorithm
            .check_and_record(&storage, "user:1", &quota, 1)
            .await
            .unwrap();
    }
    let decision = algorithm
        .check_and_record(&storage, "user:1", &quota, 1)
        .await
        .unwrap();
    assert!(decision.is_denied(), "user:1 should be rate limited");

    // user2 should still have quota
    let decision = algorithm
        .check_and_record(&storage, "user:2", &quota, 1)
        .await
        .unwrap();
    assert!(decision.is_allowed(), "user:2 should be allowed");
}

#[tokio::test]
async fn test_rate_limit_headers() {
    let storage = MemoryStorage::new();
    let algorithm = GCRA::new();
    let quota = Quota::per_minute(100).with_burst(50);

    let decision = algorithm
        .check_and_record(&storage, "test:headers", &quota, 1)
        .await
        .unwrap();

    let headers = decision.info().to_headers();

    // Verify required headers exist
    let header_names: Vec<_> = headers.iter().map(|(k, _)| *k).collect();
    assert!(
        header_names.contains(&"X-RateLimit-Limit"),
        "Missing X-RateLimit-Limit"
    );
    assert!(
        header_names.contains(&"X-RateLimit-Remaining"),
        "Missing X-RateLimit-Remaining"
    );
    assert!(
        header_names.contains(&"X-RateLimit-Reset"),
        "Missing X-RateLimit-Reset"
    );
}

#[tokio::test]
async fn test_storage_operations() {
    use skp_ratelimit::storage::{Storage, StorageEntry};
    use std::time::Duration;

    let storage = MemoryStorage::new();

    // Test set/get
    let entry = StorageEntry::new(10, 1000);
    storage
        .set("test:key", entry.clone(), Duration::from_secs(60))
        .await
        .unwrap();

    let retrieved = storage.get("test:key").await.unwrap();
    assert_eq!(retrieved, Some(entry));

    // Test delete
    storage.delete("test:key").await.unwrap();
    let retrieved = storage.get("test:key").await.unwrap();
    assert!(retrieved.is_none());
}

#[tokio::test]
async fn test_increment_operation() {
    use skp_ratelimit::storage::Storage;
    use std::time::Duration;

    let storage = MemoryStorage::new();

    let count = storage
        .increment("test:counter", 1, 1000, Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(count, 1);

    let count = storage
        .increment("test:counter", 5, 1000, Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(count, 6);
}

#[tokio::test]
async fn test_cost_parameter_basic() {
    let storage = MemoryStorage::new();
    let algorithm = GCRA::new();
    let quota = Quota::per_second(10).with_burst(10);

    // Request with cost=5 should consume 5 units
    let decision = algorithm
        .check_and_record(&storage, "test:cost", &quota, 5)
        .await
        .unwrap();
    assert!(decision.is_allowed(), "First request with cost=5 should be allowed");
    assert_eq!(decision.info().remaining, 5, "Should have 5 units remaining");

    // Another request with cost=3 should be allowed
    let decision = algorithm
        .check_and_record(&storage, "test:cost", &quota, 3)
        .await
        .unwrap();
    assert!(decision.is_allowed(), "Second request with cost=3 should be allowed");
    assert_eq!(decision.info().remaining, 2, "Should have 2 units remaining");

    // Request with cost=3 should be denied (only 2 remaining)
    let decision = algorithm
        .check_and_record(&storage, "test:cost", &quota, 3)
        .await
        .unwrap();
    assert!(decision.is_denied(), "Request with cost=3 should be denied when only 2 remaining");
}

#[tokio::test]
async fn test_cost_exhausts_quota() {
    let storage = MemoryStorage::new();
    let algorithm = GCRA::new();
    let quota = Quota::per_second(10).with_burst(10);

    // Single request with cost equal to quota should consume entire quota
    let decision = algorithm
        .check_and_record(&storage, "test:exhaust", &quota, 10)
        .await
        .unwrap();
    assert!(decision.is_allowed(), "Request with cost=10 should be allowed");
    assert_eq!(decision.info().remaining, 0, "Should have 0 units remaining");

    // Next request with cost=1 should be denied
    let decision = algorithm
        .check_and_record(&storage, "test:exhaust", &quota, 1)
        .await
        .unwrap();
    assert!(decision.is_denied(), "Next request should be denied after quota exhausted");
}

#[tokio::test]
async fn test_cost_exceeds_quota() {
    let storage = MemoryStorage::new();
    let algorithm = GCRA::new();
    let quota = Quota::per_second(5).with_burst(5);

    // Request with cost > quota should be denied immediately
    let decision = algorithm
        .check_and_record(&storage, "test:exceed", &quota, 10)
        .await
        .unwrap();
    assert!(decision.is_denied(), "Request with cost=10 should be denied when quota is only 5");
}

#[tokio::test]
async fn test_cost_with_different_algorithms() {
    use skp_ratelimit::{FixedWindow, TokenBucket, SlidingWindow};
    
    let quota = Quota::per_second(20).with_burst(20);
    let storage = MemoryStorage::new();

    // Test with FixedWindow
    let algorithm = FixedWindow::new();
    let decision = algorithm
        .check_and_record(&storage, "test:fw:cost", &quota, 7)
        .await
        .unwrap();
    assert!(decision.is_allowed(), "FixedWindow: First request with cost=7 should be allowed");
    
    let decision = algorithm
        .check_and_record(&storage, "test:fw:cost", &quota, 7)
        .await
        .unwrap();
    assert!(decision.is_allowed(), "FixedWindow: Second request with cost=7 should be allowed");
    
    let decision = algorithm
        .check_and_record(&storage, "test:fw:cost", &quota, 7)
        .await
        .unwrap();
    assert!(decision.is_denied(), "FixedWindow: Third request with cost=7 should be denied (21 > 20)");

    // Test with TokenBucket
    let algorithm = TokenBucket::new();
    let decision = algorithm
        .check_and_record(&storage, "test:tb:cost", &quota, 15)
        .await
        .unwrap();
    assert!(decision.is_allowed(), "TokenBucket: Request with cost=15 should be allowed");
    assert_eq!(decision.info().remaining, 5, "TokenBucket: Should have 5 tokens remaining");

    // Test with SlidingWindow
    let algorithm = SlidingWindow::new();
    let decision = algorithm
        .check_and_record(&storage, "test:sw:cost", &quota, 8)
        .await
        .unwrap();
    assert!(decision.is_allowed(), "SlidingWindow: Request with cost=8 should be allowed");
}

#[tokio::test]
async fn test_zero_cost() {
    let storage = MemoryStorage::new();
    let algorithm = GCRA::new();
    let quota = Quota::per_second(5).with_burst(5);

    // Request with cost=0 should be allowed without consuming quota
    let decision = algorithm
        .check_and_record(&storage, "test:zero", &quota, 0)
        .await
        .unwrap();
    assert!(decision.is_allowed(), "Request with cost=0 should be allowed");
    
    // Next normal request should still have full quota
    let decision = algorithm
        .check_and_record(&storage, "test:zero", &quota, 1)
        .await
        .unwrap();
    assert!(decision.is_allowed(), "Request after cost=0 should be allowed");
    assert_eq!(decision.info().remaining, 4, "Should have consumed only 1 unit");
}
