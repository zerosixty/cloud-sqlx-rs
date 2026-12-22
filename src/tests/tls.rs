//! Which servers the library trusts.

use serde_json::json;

use super::cloud::{Cloud, DNS_NAME, echo, new_ca};

async fn refusal(cloud: &Cloud) -> String {
    let error = cloud.dialer().dial().await.unwrap_err().to_string();
    assert!(error.contains("TLS handshake"), "{error}");
    error
}

#[tokio::test]
async fn refuses_another_ca() {
    let cloud = Cloud::start().await;
    cloud.settings().server_ca = new_ca("server CA");
    refusal(&cloud).await;
}

#[tokio::test]
async fn refuses_another_name() {
    let cloud = Cloud::start().await;
    let names = vec!["xyz.region.sql.goog".to_owned()];
    cloud.settings().server_names = ("project:other".to_owned(), names);
    let error = refusal(&cloud).await;
    assert!(error.contains("NotValidForName"), "{error}");
}

#[tokio::test]
async fn takes_an_old_certificate_with_only_a_common_name() {
    let cloud = Cloud::start().await;
    cloud.settings().server_names = ("project:instance".to_owned(), Vec::new());
    echo(&cloud.dialer()).await.unwrap();

    cloud.settings().instance["dnsName"] = json!("");
    echo(&cloud.dialer()).await.unwrap();

    cloud.settings().server_names = ("project:other".to_owned(), Vec::new());
    refusal(&cloud).await;
}

#[tokio::test]
async fn needs_the_dns_name_when_instances_share_the_ca() {
    let cloud = Cloud::start().await;
    cloud.settings().instance["serverCaMode"] = json!("GOOGLE_MANAGED_CAS_CA");
    echo(&cloud.dialer()).await.unwrap();
    assert_eq!(cloud.last_server_name().as_deref(), Some(DNS_NAME));

    cloud.settings().server_names = ("project:instance".to_owned(), Vec::new());
    refusal(&cloud).await;
}

#[tokio::test]
async fn takes_the_names_from_the_list() {
    let cloud = Cloud::start().await;
    {
        let mut settings = cloud.settings();
        settings.instance["dnsName"] = json!("");
        settings.instance["dnsNames"] = json!([{"name": DNS_NAME.to_uppercase()}]);
    }
    echo(&cloud.dialer()).await.unwrap();
}
