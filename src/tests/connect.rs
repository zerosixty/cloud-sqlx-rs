//! What a connection does when it can't reach the instance.

use std::{net::SocketAddr, time::Duration};

use serde_json::json;

use super::cloud::{Cloud, INSTANCE, echo, new_ca};
use crate::Dialer;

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

/// The first name of the instance refuses the connection, and the second one works.
const DEAD: &str = "a.project.region.sql-psc.goog";
const ALIVE: &str = "b.project.region.sql-psc.goog";

/// An address that refuses at once, because nothing can listen on the port 0.
fn closed() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

/// An instance with Private Service Connect and without an IP address.
async fn cloud_with_psc() -> Cloud {
    let cloud = Cloud::start().await;
    let name = |name: &str, kind: &str, scope: &str| json!({"name": name, "connectionType": kind, "dnsScope": scope});
    {
        let mut settings = cloud.settings();
        settings.hosts = [
            (DEAD.to_owned(), closed()),
            (ALIVE.to_owned(), cloud.server()),
            ("a.example.com".to_owned(), closed()),
        ]
        .into();
        settings.instance["pscEnabled"] = json!(true);
        settings.instance["ipAddresses"] = json!([]);
        settings.instance["dnsNames"] = json!([
            name("db.example.com", "PRIVATE_SERVICE_CONNECT", "CLUSTER"),
            name("public.example.com", "PUBLIC", "INSTANCE"),
            name("a.example.com", "PRIVATE_SERVICE_CONNECT", "INSTANCE"),
            name(&format!("{ALIVE}."), "PRIVATE_SERVICE_CONNECT", "INSTANCE"),
            name(&format!("{DEAD}."), "PRIVATE_SERVICE_CONNECT", "INSTANCE"),
        ]);
        settings.server_names = ("other".to_owned(), vec![ALIVE.to_owned()]);
    }
    cloud
}

#[tokio::test]
async fn takes_the_next_psc_name_when_one_refuses() {
    let cloud = cloud_with_psc().await;
    echo(&cloud.dialer_from(Dialer::builder(INSTANCE).psc()))
        .await
        .unwrap();
    assert_eq!(cloud.last_server_name().as_deref(), Some(ALIVE));
    // The first try worked, so nothing was renewed.
    assert_eq!(cloud.calls("settings"), 1);
}

#[tokio::test]
async fn shows_every_psc_name_that_refuses() {
    let cloud = cloud_with_psc().await;
    cloud.settings().hosts.insert(ALIVE.to_owned(), closed());
    let error = echo(&cloud.dialer()).await.unwrap_err().to_string();
    // The names of Cloud SQL come first.
    let places = [DEAD, ALIVE, "a.example.com"].map(|name| error.find(name).unwrap());
    assert!(places.is_sorted(), "{error}");
    for name in ["db.example.com", "public.example.com"] {
        assert!(!error.contains(name), "{error}");
    }
}

#[tokio::test]
async fn takes_the_old_field_for_the_psc_name() {
    let cloud = cloud_with_psc().await;
    {
        let mut settings = cloud.settings();
        settings.instance["dnsNames"] = json!([]);
        settings.instance["dnsName"] = json!(format!("{ALIVE}."));
    }
    let psc = Dialer::builder(INSTANCE).psc();
    echo(&cloud.dialer_from(psc.clone())).await.unwrap();

    cloud.settings().instance["pscEnabled"] = json!(false);
    let error = echo(&cloud.dialer_from(psc)).await.unwrap_err();
    assert!(error.to_string().contains("Private Service Connect"));
}

#[tokio::test]
async fn refuses_another_name_behind_psc() {
    let cloud = cloud_with_psc().await;
    let names = vec!["c.project.region.sql-psc.goog".to_owned()];
    cloud.settings().server_names = ("other".to_owned(), names);
    let error = echo(&cloud.dialer()).await.unwrap_err().to_string();
    assert!(error.contains("NotValidForName"), "{error}");
}

#[tokio::test]
async fn chooses_the_address() {
    let cloud = cloud_with_psc().await;
    let auto = Dialer::builder(INSTANCE);
    let private = auto.clone().private_ip();
    let psc = auto.clone().psc();
    // The library reads only the address that it takes, so a wrong one shows the choice.
    let address = |kind, ip| json!({"type": kind, "ipAddress": ip});
    let addresses = |list: serde_json::Value| cloud.settings().instance["ipAddresses"] = list;
    let error_of = async |builder| {
        let error = echo(&cloud.dialer_from(builder)).await.unwrap_err();
        error.to_string()
    };

    echo(&cloud.dialer_from(auto.clone())).await.unwrap();
    assert!(error_of(private.clone()).await.contains("no private IP"));

    addresses(json!([address("PRIVATE", "private one")]));
    assert!(error_of(auto.clone()).await.contains("`private one`"));
    assert!(error_of(private.clone()).await.contains("`private one`"));
    echo(&cloud.dialer_from(psc)).await.unwrap();

    addresses(json!([
        address("PRIVATE", "private one"),
        address("PRIMARY", "public one")
    ]));
    assert!(error_of(auto.clone()).await.contains("`public one`"));
    assert!(error_of(private).await.contains("`private one`"));

    cloud.settings().instance["pscEnabled"] = json!(false);
    addresses(json!([]));
    assert!(error_of(auto).await.contains("no address"));
}

#[tokio::test]
async fn refuses_two_ways_at_once() {
    let builder = Dialer::builder(INSTANCE).private_ip().psc();
    let error = builder.build().unwrap_err().to_string();
    assert!(error.contains("not both"), "{error}");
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
