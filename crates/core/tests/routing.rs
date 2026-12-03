use email_forensics::investigation::Investigation;

#[test]
fn preserves_received_header_order_and_extracts_reported_hop_fields() {
    let source = b"Received: from mx-two.example (192.0.2.20) by mx-three.example with ESMTPS id Q3 for <user@example.test>; Fri, 20 Nov 2026 10:03:00 +0000\r\nReceived: from mx-one.example ([192.0.2.10]) by mx-two.example with ESMTP id Q2; Fri, 20 Nov 2026 10:02:00 +0000\r\nReceived: malformed legacy trace\r\nFrom: sender@example.test\r\nSubject: routing\r\n\r\nbody\r\n";
    let item = Investigation::examine("case", "evidence", "route.eml", source.to_vec()).unwrap();
    let hops = item.routing();
    assert_eq!(hops.len(), 3);
    // Original header order is newest first. UI assigns increasing hop numbers
    // from the bottom (earliest) towards the receiver side at the top.
    assert_eq!(hops[0].by.as_deref(), Some("mx-three.example"));
    assert_eq!(hops[0].from.as_deref(), Some("mx-two.example"));
    assert_eq!(hops[0].protocol.as_deref(), Some("ESMTPS"));
    assert_eq!(hops[0].queue_id.as_deref(), Some("Q3"));
    assert_eq!(hops[0].recipient.as_deref(), Some("<user@example.test>"));
    assert!(
        hops[0]
            .original_timestamp
            .as_deref()
            .unwrap()
            .contains("+0000")
    );
    assert_eq!(hops[1].reported_ip.as_deref(), Some("192.0.2.10"));
    assert_eq!(
        hops[2].from, None,
        "malformed trace remains represented, without invented endpoints"
    );
    assert_eq!(hops[2].reference.context.occurrence, Some(3));
    assert!(
        hops.iter()
            .all(|hop| hop.reference.context.header_name.as_deref() == Some("Received"))
    );
}

#[test]
fn keeps_reported_from_and_by_addresses_attached_to_their_own_endpoints() {
    let source = b"Received: from relay.example (192.0.2.44) by mx.example ([2001:db8::25]) with ESMTP; Fri, 20 Nov 2026 10:15:00 +0000\r\nFrom: sender@example.test\r\nSubject: endpoint attribution\r\n\r\nbody\r\n";
    let item = Investigation::examine("case", "evidence", "route.eml", source.to_vec()).unwrap();
    let hops = item.routing();
    assert_eq!(hops[0].from.as_deref(), Some("relay.example"));
    assert_eq!(hops[0].reported_ip.as_deref(), Some("192.0.2.44"));
    assert_eq!(hops[0].by.as_deref(), Some("mx.example"));
    assert_eq!(hops[0].reported_by_ip.as_deref(), Some("[2001:db8::25]"));
}
