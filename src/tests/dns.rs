//! Your own DNS names, and what happens when a name points to another instance.

use std::{io::ErrorKind, time::Duration};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::cloud::{Cloud, DNS_NAME, INSTANCE, Record, echo};
use crate::Dialer;

const NAME: &str = "db.example.com";
const OTHER: &str = "project:region:other";

/// The name points to the instance, and both instances have it in their certificate.
async fn cloud_with_dns() -> Cloud {
    let cloud = Cloud::start().await;
    {
        let mut settings = cloud.settings();
        settings.dns.insert(NAME.to_owned(), Record::Text(INSTANCE));
        settings.instance["serverCaMode"] = json!("CUSTOMER_MANAGED_CAS_CA");
        settings.instance["customSubjectAlternativeNames"] = json!([NAME]);
        settings.server_names = ("other".to_owned(), vec![NAME.to_owned()]);
    }
    cloud
}

fn point(cloud: &Cloud, name: &str, record: Record) {
    cloud.settings().dns.insert(name.to_owned(), record);
}

#[tokio::test]
async fn follows_the_records() {
    let cloud = cloud_with_dns().await;
    let connect = async || {
        cloud.settings().refusals = 0;
        echo(&cloud.dialer_from(Dialer::builder(NAME))).await
    };
    connect().await.unwrap();
    assert_eq!(cloud.last_instance(), "instance");

    point(&cloud, NAME, Record::Alias("next.example.com"));
    point(&cloud, "next.example.com", Record::Text(OTHER));
    connect().await.unwrap();
    assert_eq!(cloud.last_instance(), "other");
    assert_eq!(cloud.calls("resolve"), 0);

    point(&cloud, "next.example.com", Record::Alias(DNS_NAME));
    connect().await.unwrap();
    assert_eq!(cloud.last_instance(), "instance");
    assert_eq!(cloud.calls("resolve"), 1);

    // The order of the records changes nothing, and other texts don't count.
    point(
        &cloud,
        NAME,
        Record::Texts(&[OTHER, "v=spf1 -all", INSTANCE]),
    );
    connect().await.unwrap();
    assert_eq!(cloud.last_instance(), "instance");
    assert_eq!(cloud.last_server_name().as_deref(), Some(NAME));

    point(&cloud, NAME, Record::Text("v=spf1 -all"));
    let error = connect().await.unwrap_err().to_string();
    assert!(error.contains(NAME), "{error}");
    assert!(error.contains("TXT"), "{error}");
}

#[tokio::test]
async fn follows_at_most_ten_names() {
    let cloud = cloud_with_dns().await;
    let names = [
        NAME,
        "n1.example.com",
        "n2.example.com",
        "n3.example.com",
        "n4.example.com",
        "n5.example.com",
        "n6.example.com",
        "n7.example.com",
        "n8.example.com",
        "n9.example.com",
        "n10.example.com",
    ];
    for pair in names.windows(2) {
        point(&cloud, pair[0], Record::Alias(pair[1]));
    }
    // The tenth name has the instance, and then the eleventh one.
    point(&cloud, names[9], Record::Text(INSTANCE));
    echo(&cloud.dialer_from(Dialer::builder(NAME)))
        .await
        .unwrap();
    point(&cloud, names[9], Record::Alias(names[10]));
    point(&cloud, names[10], Record::Text(INSTANCE));
    let dialer = cloud.dialer_from(Dialer::builder(NAME));
    let error = echo(&dialer).await.unwrap_err().to_string();
    assert!(error.contains("more than 10"), "{error}");
}

#[tokio::test]
async fn moves_to_the_new_instance_by_the_timer() {
    let cloud = cloud_with_dns().await;
    let dialer = cloud.dialer_from(Dialer::builder(NAME));
    let (mut waiting, _) = dialer.dial_with(b"hello").await.unwrap();
    let (mut active, _) = dialer.dial_with(b"hello").await.unwrap();
    // This one waits for the database while the name moves.
    let waiting = tokio::spawn(async move { waiting.read_u8().await });

    // The same instance changes nothing.
    dialer.named().tick();
    dialer.named().finished(2).await;
    active.write_all(b"x").await.unwrap();
    assert_eq!(active.read_u8().await.unwrap(), b'x');

    point(&cloud, NAME, Record::Text(OTHER));
    dialer.named().tick();
    dialer.named().finished(3).await;
    let closed = ErrorKind::ConnectionAborted;
    assert_eq!(active.write(b"x").await.unwrap_err().kind(), closed);
    // The end wakes the other task up, so one turn is enough for it.
    tokio::task::yield_now().await;
    assert!(waiting.is_finished());
    assert_eq!(waiting.await.unwrap().unwrap_err().kind(), closed);
    echo(&dialer).await.unwrap();
    assert_eq!(cloud.last_instance(), "other");
}

#[tokio::test]
async fn moves_to_the_new_instance_after_a_failed_connection() {
    let cloud = cloud_with_dns().await;
    let dialer = cloud.dialer_from(Dialer::builder(NAME));
    echo(&dialer).await.unwrap();
    point(&cloud, NAME, Record::Text(OTHER));
    echo(&dialer).await.unwrap();
    assert_eq!(cloud.last_instance(), "instance");
    cloud.settings().refusals = 1;
    echo(&dialer).await.unwrap();
    assert_eq!(cloud.last_instance(), "other");
    // The old instance got no second try.
    assert_eq!(cloud.calls("settings"), 2);
}

#[tokio::test]
async fn does_not_flood_dns_while_the_instance_is_down() {
    let cloud = cloud_with_dns().await;
    let dialer = cloud.dialer_from(Dialer::builder(NAME));
    echo(&dialer).await.unwrap();
    cloud.settings().refusals = u32::MAX;
    let before = cloud.calls("dns");
    for _ in 0..5 {
        echo(&dialer).await.unwrap_err();
    }
    assert_eq!(cloud.calls("dns"), before + 1);
    cloud.pass(Duration::from_secs(30));
    echo(&dialer).await.unwrap_err();
    assert_eq!(cloud.calls("dns"), before + 2);
}

#[tokio::test]
async fn does_not_wait_for_dns() {
    let cloud = cloud_with_dns().await;
    let dialer = cloud.dialer_from(Dialer::builder(NAME));
    echo(&dialer).await.unwrap();
    let before = cloud.calls("dns");
    cloud.hold("dns");
    dialer.named().tick();
    cloud.called("dns", before + 1).await;
    echo(&dialer).await.unwrap();
}

/// The clock of tokio jumps to the next timer, so the test itself doesn't wait.
#[tokio::test]
async fn gives_up_on_a_silent_dns_after_a_failed_connection() {
    let cloud = cloud_with_dns().await;
    let dialer = cloud.dialer_from(Dialer::builder(NAME));
    let link = dialer.named().link().await.unwrap();
    cloud.hold("dns");
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    assert!(dialer.named().moved_from(&link).await.is_none());
    assert_eq!(start.elapsed().as_secs(), 5);
}

#[tokio::test]
async fn keeps_the_connections_while_dns_is_down() {
    let cloud = cloud_with_dns().await;
    let dialer = cloud.dialer_from(Dialer::builder(NAME));
    let (mut open, _) = dialer.dial_with(b"hello").await.unwrap();
    cloud.settings().dns_works = false;
    dialer.named().tick();
    dialer.named().finished(2).await;
    assert!(cloud.calls("dns") > 1);
    open.write_all(b"x").await.unwrap();
    assert_eq!(open.read_u8().await.unwrap(), b'x');
    echo(&dialer).await.unwrap();
    // A failed connection gets its second try with the known instance.
    cloud.settings().refusals = 1;
    echo(&dialer).await.unwrap();
    assert_eq!(cloud.last_instance(), "instance");
}

#[tokio::test]
async fn looks_up_again_after_a_failed_start() {
    let cloud = cloud_with_dns().await;
    cloud.settings().dns_works = false;
    let dialer = cloud.dialer_from(Dialer::builder(NAME));
    let error = echo(&dialer).await.unwrap_err().to_string();
    assert!(error.contains(NAME), "{error}");
    cloud.settings().dns_works = true;
    cloud.pass(Duration::from_secs(30));
    echo(&dialer).await.unwrap();
}

#[tokio::test]
async fn keeps_a_connection_without_its_dialer() {
    let cloud = cloud_with_dns().await;
    let dialer = cloud.dialer_from(Dialer::builder(NAME));
    let (mut open, _) = dialer.dial_with(b"hello").await.unwrap();
    drop(dialer);
    open.write_all(b"x").await.unwrap();
    assert_eq!(open.read_u8().await.unwrap(), b'x');
}

#[tokio::test]
async fn needs_the_name_on_the_instance() {
    let cloud = cloud_with_dns().await;
    let connect = async || {
        let dialer = cloud.dialer_from(Dialer::builder(NAME));
        echo(&dialer).await.map_err(|error| error.to_string())
    };
    // The certificate alone isn't enough.
    cloud.settings().instance["customSubjectAlternativeNames"] = json!([]);
    let error = connect().await.unwrap_err();
    assert!(error.contains("doesn't have the DNS name"), "{error}");

    // The list alone isn't enough.
    cloud.settings().instance["customSubjectAlternativeNames"] = json!([NAME]);
    cloud.settings().server_names = ("project:instance".to_owned(), Vec::new());
    let error = connect().await.unwrap_err();
    assert!(error.contains("NotValidForName"), "{error}");

    // An instance with its own CA can't have such a name. Its common name is enough.
    cloud.settings().instance["serverCaMode"] = json!("GOOGLE_MANAGED_INTERNAL_CA");
    cloud.settings().instance["customSubjectAlternativeNames"] = json!([]);
    connect().await.unwrap();
    cloud.settings().server_names = ("project:other".to_owned(), vec![DNS_NAME.to_owned()]);
    let error = connect().await.unwrap_err();
    assert!(error.contains("NotValidForName"), "{error}");
}
