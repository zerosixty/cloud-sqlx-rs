//! What a connection does when it can't reach the instance.

use std::time::Duration;

use serde_json::json;

use super::cloud::{Cloud, INSTANCE, echo, new_ca};
use crate::{Dialer, IpType};

#[tokio::test]
async fn renews_everything_once_after_a_refused_connection() {
    let cloud = Cloud::start().await;
    let dialer = cloud.dialer();
    echo(&dialer).await.unwrap();
    cloud.settings().refusals = 1;
    echo(&dialer).await.unwrap();
    assert_eq!(cloud.last_login(), Some(1));
    assert_eq!(cloud.calls("settings"), 2);
    assert_eq!(cloud.calls("certificate"), 2);
}

#[tokio::test]
async fn learns_a_new_ca_after_a_failed_handshake() {
    let cloud = Cloud::start().await;
    let dialer = cloud.dialer();
    echo(&dialer).await.unwrap();
    {
        let mut settings = cloud.settings();
        settings.server_ca = new_ca("next server CA");
        settings.shown_ca = settings.server_ca.clone();
    }
    drop(dialer.dial().await.unwrap());
    assert_eq!(cloud.calls("settings"), 2);
}

#[tokio::test]
async fn does_not_flood_the_api_while_the_instance_is_down() {
    let cloud = Cloud::start().await;
    cloud.settings().refusals = u32::MAX;
    let dialer = cloud.dialer();
    for _ in 0..10 {
        let error = echo(&dialer).await.unwrap_err().to_string();
        assert!(error.contains("the instance"), "{error}");
    }
    assert_eq!(dialer.refresher().started(), 2);
    cloud.pass(Duration::from_secs(30));
    echo(&dialer).await.unwrap_err();
    assert_eq!(dialer.refresher().started(), 3);
}

#[tokio::test]
async fn tries_once_more_without_a_refresh_right_after_one() {
    let cloud = Cloud::start().await;
    let dialer = cloud.dialer();
    for _ in 0..2 {
        cloud.settings().refusals = 1;
        echo(&dialer).await.unwrap();
        assert_eq!(dialer.refresher().started(), 2);
    }
}

#[tokio::test]
async fn shows_both_errors_when_the_renewal_fails_too() {
    let cloud = Cloud::start().await;
    let dialer = cloud.dialer();
    echo(&dialer).await.unwrap();
    {
        let mut settings = cloud.settings();
        settings.refusals = 1;
        settings.admin_failures = (u32::MAX, 403);
    }
    let error = echo(&dialer).await.unwrap_err().to_string();
    assert!(error.contains("the instance"), "{error}");
    assert!(error.contains("the fake API fails"), "{error}");
}

#[tokio::test]
async fn chooses_the_ip_address() {
    let cloud = Cloud::start().await;
    let private = Dialer::builder(INSTANCE).ip_type(IpType::Private);
    let public = Dialer::builder(INSTANCE).ip_type(IpType::Public);
    let error = echo(&cloud.dialer_from(private.clone())).await.unwrap_err();
    assert!(error.to_string().contains("no private IP address"));

    cloud.settings().instance["ipAddresses"] =
        json!([{"type": "PRIVATE", "ipAddress": "127.0.0.1"}]);
    echo(&cloud.dialer()).await.unwrap();
    echo(&cloud.dialer_from(private)).await.unwrap();
    let error = echo(&cloud.dialer_from(public)).await.unwrap_err();
    assert!(error.to_string().contains("no public IP address"));
}

#[tokio::test]
async fn refuses_an_instance_in_another_region() {
    let cloud = Cloud::start().await;
    cloud.settings().instance["region"] = json!("elsewhere");
    let error = echo(&cloud.dialer()).await.unwrap_err();
    assert!(error.to_string().contains("`elsewhere`"), "{error}");
}

#[tokio::test]
async fn refuses_a_wrong_name() {
    let error = Dialer::builder("instance").build().unwrap_err();
    assert!(error.to_string().contains("`project:region:instance`"));
}

#[test]
fn needs_a_runtime() {
    let error = Dialer::builder(INSTANCE).build().unwrap_err();
    assert!(error.to_string().contains("tokio runtime"), "{error}");
}
