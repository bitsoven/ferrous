use super::*;

#[test]
fn malformed_and_hostile_packets_are_dropped_without_panicking() {
    let mut core = core();
    let now = 1000;
    let valid = discover(MAC_A, 40);
    let mut cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![1, 2, 3],
        valid.get(..100).expect("prefix").to_vec(),
        {
            let mut broken = valid.clone();
            broken[0] = 2; // BootReply from a client
            broken
        },
        {
            let mut broken = valid.clone();
            broken[0] = 0xee;
            broken
        },
        {
            let mut broken = valid.clone();
            broken[2] = 7; // hlen != 6
            broken
        },
        {
            let mut broken = valid.clone();
            broken[0] = 3; // unknown opcode
            broken
        },
        {
            let mut broken = valid.clone();
            broken[236] = 0; // broken magic cookie
            broken
        },
    ];
    // A truncated option header at the end.
    let mut truncated = valid.clone();
    truncated.truncate(valid.len() - 1);
    truncated.push(12);
    cases.push(truncated);
    // Options with declared lengths longer than the buffer.
    let mut overlong = valid.clone();
    overlong.extend_from_slice(&[12, 200, b'a']);
    cases.push(overlong);
    // Option codes that panic dhcproto's full decoder if not filtered out.
    for hostile_code in [81u8, 90, 93, 96, 119, 121] {
        let mut packet = valid.clone();
        packet.pop(); // remove END
        packet.extend_from_slice(&[hostile_code, 0, 255]);
        cases.push(packet);
    }
    for packet in cases {
        let _ = core.handle(&packet, client_addr(), now);
    }

    // Every option code/length combination, including zero-length risky ones.
    let mut header = valid.clone();
    header.truncate(240);
    for code in 0u8..=255 {
        for length in 0u8..=3 {
            let mut packet = header.clone();
            packet.extend_from_slice(&[code, length]);
            packet.extend(std::iter::repeat_n(0u8, usize::from(length)));
            packet.push(255);
            let _ = core.handle(&packet, client_addr(), now);
        }
    }

    // Deterministic pseudo-random garbage.
    let mut state: u64 = 0x1234_5678_9abc_def0;
    for length in 0..600usize {
        let mut packet = vec![0u8; length];
        for byte in &mut packet {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            *byte = (state >> 33) as u8;
        }
        let _ = core.handle(&packet, client_addr(), now);
    }

    // A hostile option the server ignores must not prevent a valid offer.
    let mut packet = valid.clone();
    packet.pop();
    packet.extend_from_slice(&[81, 0, 255]);
    let outcome = core.handle(&packet, client_addr(), now);
    assert!(outcome.reply.is_some());
}
