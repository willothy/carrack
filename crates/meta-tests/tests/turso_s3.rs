//! The suite on a Turso store logged to S3 (MinIO in CI), restored after
//! each case like `turso_bucket`. Needs `CARRACK_TEST_S3_URL`.

use carrack_meta_tests::fixtures;

carrack_meta_tests::suite!(fixtures::turso_s3, after = fixtures::restore_matches);
