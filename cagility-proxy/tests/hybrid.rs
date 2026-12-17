mod common;

#[test]
fn hybrid_negotiates_post_quantum_and_echoes() {
    let (addr, _) = common::start("hybrid");
    let info = common::roundtrip(addr);
    assert!(info.contains("MLKEM"), "{info}");
}
