# cloud-sqlx

A Cloud SQL connector for Rust with automatic IAM login, for sqlx and any other driver.

**In development. This version does not connect to a database yet.** It only parses the connection name of an instance:

```rust
use cloud_sqlx::InstanceName;

let name: InstanceName = "my-project:europe-west1:my-instance".parse().unwrap();
assert_eq!(name.region(), "europe-west1");
```

Version 0.1.0 will open an sqlx pool for Postgres with an IAM login and no password.

## License

MIT
