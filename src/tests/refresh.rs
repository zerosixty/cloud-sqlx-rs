//! When the certificate gets renewed, and who waits for it.

use std::time::Duration;

use super::cloud::{Cloud, HOUR, echo};
use crate::Dialer;

const MINUTE: Duration = Duration::from_mins(1);
const SECOND: Duration = Duration::from_secs(1);

/// A cloud and a dialer whose first refresh is over. The certificate ends in an hour.
async fn warm() -> (Cloud, Dialer) {
    let cloud = Cloud::start().await;
    let dialer = cloud.dialer();
    echo(&dialer).await.unwrap();
    dialer.refresher().settled(1, cloud.now() + HOUR).await;
    (cloud, dialer)
}

#[tokio::test]
async fn keeps_a_certificate_with_more_than_four_minutes() {
    let (cloud, dialer) = warm().await;
    cloud.pass(HOUR - 4 * MINUTE - SECOND);
    dialer.refresher().tick();
    echo(&dialer).await.unwrap();
    assert_eq!(dialer.refresher().started(), 1);
}

#[tokio::test]
async fn renews_in_the_background_before_the_end() {
    for left in [4 * MINUTE, 31 * SECOND] {
        let (cloud, dialer) = warm().await;
        cloud.pass(HOUR - left);
        // The connection works while the refresh gets no answer.
        cloud.hold("login");
        echo(&dialer).await.unwrap();
        assert_eq!(cloud.last_login(), Some(0));
        assert_eq!(dialer.refresher().started(), 2);

        cloud.release("login");
        dialer.refresher().settled(2, cloud.now() + HOUR).await;
        echo(&dialer).await.unwrap();
        assert_eq!(cloud.last_login(), Some(1));
        assert_eq!(dialer.refresher().started(), 2);
    }
}

#[tokio::test]
async fn waits_for_a_new_certificate_at_the_end() {
    let (cloud, dialer) = warm().await;
    cloud.pass(HOUR - 30 * SECOND);
    echo(&dialer).await.unwrap();
    assert_eq!(cloud.last_login(), Some(1));
}

#[tokio::test]
async fn does_not_wait_for_the_address_of_the_instance_again() {
    let (cloud, dialer) = warm().await;
    cloud.pass(2 * HOUR);
    cloud.hold("settings");
    echo(&dialer).await.unwrap();
    assert_eq!(cloud.last_login(), Some(1));
}

#[tokio::test]
async fn learns_the_end_of_the_token_without_waiting_for_it() {
    let cloud = Cloud::start().await;
    cloud.settings().token_life = 10 * MINUTE;
    cloud.hold("tokeninfo");
    let dialer = cloud.dialer();
    echo(&dialer).await.unwrap();

    // The token ends before the certificate, so it sets the time of the next refresh.
    cloud.release("tokeninfo");
    let end = cloud.now() + 10 * MINUTE;
    dialer.refresher().settled(1, end).await;
    cloud.pass(6 * MINUTE - SECOND);
    echo(&dialer).await.unwrap();
    assert_eq!(dialer.refresher().started(), 1);
    cloud.pass(SECOND);
    echo(&dialer).await.unwrap();
    assert_eq!(dialer.refresher().started(), 2);
}

#[tokio::test]
async fn takes_a_short_life_when_tokeninfo_fails() {
    let cloud = Cloud::start().await;
    cloud.settings().tokeninfo_works = false;
    let dialer = cloud.dialer();
    echo(&dialer).await.unwrap();
    cloud.pass(3 * MINUTE - SECOND);
    echo(&dialer).await.unwrap();
    assert_eq!(dialer.refresher().started(), 1);
    cloud.pass(SECOND);
    echo(&dialer).await.unwrap();
    assert_eq!(dialer.refresher().started(), 2);
}

#[tokio::test]
async fn shares_one_refresh_between_connections() {
    let (cloud, dialer) = warm().await;
    // The clock jumps, as after the sleep of a laptop.
    cloud.pass(2 * HOUR);
    cloud.hold("login");
    let connections: Vec<_> = (0..50)
        .map(|_| {
            let dialer = dialer.clone();
            tokio::spawn(async move { echo(&dialer).await })
        })
        .collect();
    cloud.called("login", 2).await;
    cloud.release("login");
    for connection in connections {
        connection.await.unwrap().unwrap();
    }
    assert_eq!(dialer.refresher().started(), 2);
    assert_eq!(cloud.last_login(), Some(1));
}

#[tokio::test]
async fn goes_on_after_the_connection_that_started_it_is_gone() {
    let (cloud, dialer) = warm().await;
    cloud.pass(2 * HOUR);
    cloud.hold("login");
    tokio::select! {
        _ = echo(&dialer) => panic!("the connection didn't wait"),
        () = cloud.called("login", 2) => {}
    }
    cloud.release("login");
    dialer.refresher().finished(2).await;
    echo(&dialer).await.unwrap();
    assert_eq!(cloud.last_login(), Some(1));
    assert_eq!(dialer.refresher().started(), 2);
}

#[tokio::test]
async fn renews_by_the_timer() {
    let (cloud, dialer) = warm().await;
    cloud.pass(HOUR - 4 * MINUTE);
    dialer.refresher().tick();
    assert_eq!(dialer.refresher().started(), 2);
    // The refresh runs already.
    dialer.refresher().tick();
    assert_eq!(dialer.refresher().started(), 2);
    dialer.refresher().settled(2, cloud.now() + HOUR).await;
}

#[tokio::test]
async fn asks_again_after_the_metadata_server_gave_the_old_token() {
    let (cloud, dialer) = warm().await;
    let end = cloud.now() + HOUR;
    cloud.settings().same_token = true;
    cloud.pass(HOUR - 3 * MINUTE);
    dialer.refresher().tick();
    dialer.refresher().settled(2, end).await;

    cloud.settings().same_token = false;
    dialer.refresher().tick();
    dialer.refresher().settled(3, cloud.now() + HOUR).await;
    echo(&dialer).await.unwrap();
    assert_eq!(cloud.last_login(), Some(1));
}

#[tokio::test]
async fn gives_a_known_error_without_a_new_call() {
    let cloud = Cloud::start().await;
    cloud.settings().admin_failures = (u32::MAX, 403);
    let dialer = cloud.dialer();
    for _ in 0..5 {
        let error = echo(&dialer).await.unwrap_err().to_string();
        assert!(error.contains("403"), "{error}");
        assert!(error.contains("the fake API fails"), "{error}");
    }
    assert_eq!(dialer.refresher().started(), 1);
    cloud.settings().admin_failures = (0, 403);
    cloud.pass(30 * SECOND);
    echo(&dialer).await.unwrap();
    assert_eq!(dialer.refresher().started(), 2);
}

#[tokio::test]
async fn does_not_flood_the_api_while_it_is_down() {
    let (cloud, dialer) = warm().await;
    cloud.settings().admin_failures = (u32::MAX, 403);
    cloud.pass(HOUR - 3 * MINUTE);
    for _ in 0..5 {
        echo(&dialer).await.unwrap();
        dialer.refresher().finished(2).await;
    }
    assert_eq!(cloud.last_login(), Some(0));
    assert_eq!(dialer.refresher().started(), 2);
}

#[tokio::test]
async fn keeps_the_old_certificate_while_the_api_is_down() {
    let (cloud, dialer) = warm().await;
    cloud.settings().admin_failures = (u32::MAX, 403);
    cloud.pass(HOUR - SECOND);
    echo(&dialer).await.unwrap();
    assert_eq!(cloud.last_login(), Some(0));
    assert_eq!(dialer.refresher().started(), 2);
}

#[tokio::test]
async fn tries_again_after_an_error_of_the_server() {
    let cloud = Cloud::start().await;
    cloud.settings().admin_failures = (4, 503);
    let dialer = cloud.dialer();
    echo(&dialer).await.unwrap();
    assert_eq!(dialer.refresher().started(), 1);
}

#[tokio::test]
async fn works_after_the_clock_was_set_back() {
    let (cloud, dialer) = warm().await;
    cloud.set_back(2 * HOUR);
    // The instance doesn't take a certificate from the future.
    echo(&dialer).await.unwrap();
    assert_eq!(cloud.last_login(), Some(1));
}
