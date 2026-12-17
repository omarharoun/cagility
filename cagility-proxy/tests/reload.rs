mod common;
use std::time::{Duration, Instant};

#[test]
fn policy_change_switches_new_connections() {
    let (addr, policy) = common::start("hybrid");
    assert!(common::roundtrip(addr).contains("MLKEM"));
    std::fs::write(&policy, "profile = \"classic\"\n").unwrap();
    let t = Instant::now();
    loop {
        let info = common::roundtrip(addr);
        if !info.contains("MLKEM") {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(5), "no reload: {info}");
        std::thread::sleep(Duration::from_millis(50));
    }
}
