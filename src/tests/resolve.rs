//! The DNS names that Cloud SQL makes.

use serde_json::json;

use super::cloud::{Cloud, DNS_NAME, echo};
use crate::Dialer;

#[tokio::test]
async fn asks_the_api_about_a_name_of_cloud_sql() {
    let cloud = Cloud::start().await;
    let dialer = cloud.dialer_from(Dialer::builder(DNS_NAME.to_uppercase()));
    echo(&dialer).await.unwrap();
    assert_eq!(cloud.last_instance(), "instance");
    // Such a name never points to another instance.
    dialer.named().tick();
    cloud.settings().refusals = 1;
    echo(&dialer).await.unwrap();
    assert_eq!(cloud.calls("resolve"), 1);
    assert_eq!(cloud.calls("dns"), 0);
}

#[tokio::test]
async fn shows_the_error_of_the_lookup() {
    let cloud = Cloud::start().await;
    cloud.settings().admin_failures = (u32::MAX, 403);
    let dialer = cloud.dialer_from(Dialer::builder(DNS_NAME));
    for _ in 0..3 {
        let error = echo(&dialer).await.unwrap_err().to_string();
        assert!(error.contains("the fake API fails"), "{error}");
    }
    assert_eq!(cloud.calls("resolve"), 1);
}

#[tokio::test]
async fn needs_the_wanted_name_in_the_certificate() {
    let cloud = Cloud::start().await;
    {
        let mut settings = cloud.settings();
        settings.instance["serverCaMode"] = json!("GOOGLE_MANAGED_CAS_CA");
        settings.instance["dnsNames"] = json!([{"name": "other.project.region.sql.goog"}]);
        let names = vec!["other.project.region.sql.goog".to_owned()];
        settings.server_names = ("project:instance".to_owned(), names);
    }
    // The other name belongs to the instance too, but the application didn't ask for it.
    let error = echo(&cloud.dialer_from(Dialer::builder(DNS_NAME)))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("NotValidForName"), "{error}");
}

#[cfg(not(feature = "dns"))]
#[tokio::test]
async fn names_the_feature_for_other_names() {
    let error = Dialer::builder("db.example.com").build().unwrap_err();
    let error = error.to_string();
    assert!(error.contains("`db.example.com`"), "{error}");
    assert!(error.contains("feature `dns`"), "{error}");
}
