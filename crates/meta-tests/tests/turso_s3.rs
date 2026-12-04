//! The suite on a Turso store logged to S3 (MinIO in CI), restored after
//! each case like `turso_bucket`. Needs `GANTRY_TEST_S3_URL`.

use gantry_meta_tests::fixtures;

gantry_meta_tests::suite!(fixtures::turso_s3, after = fixtures::restore_matches);
