use super::*;
use crate::mcs::{self, DomainPdu};
use crate::x224::{PROTOCOL_HYBRID, PROTOCOL_SSL};

const USER: u16 = 1005;

fn session() -> ServerSession {
    ServerSession::new(SessionConfig {
        width: 800,
        height: 600,
        requested_protocols: PROTOCOL_SSL | PROTOCOL_HYBRID,
        selected_protocol: PROTOCOL_SSL,
        compression: true,
    })
}

fn io(data: &[u8]) -> Vec<u8> {
    x224::data(&mcs::send_data_request(USER, connect::IO_CHANNEL, data))
}

/// The I/O channel payloads among the server's output.
fn io_out(s: &mut ServerSession) -> Vec<Vec<u8>> {
    s.take_output()
        .iter()
        .filter_map(
            |f| match mcs::parse_domain_pdu(x224::data_payload(f).ok()?).ok()? {
                DomainPdu::SendDataIndication { channel, data } => {
                    assert_eq!(channel, connect::IO_CHANNEL);
                    Some(data.to_vec())
                }
                _ => None,
            },
        )
        .collect()
}

/// Runs the client side up to the Logon event, with one static channel.
fn up_to_logon(s: &mut ServerSession) -> Credentials {
    let kb = crate::KeyboardInfo::default();
    let channels = [("cliprdr", 0xC0A0_0000)];
    let settings = crate::gcc::ClientSettings {
        width: 1024,
        height: 768,
        keyboard: &kb,
        client_name: "T",
        selected_protocol: PROTOCOL_SSL,
        scale: 100,
        color_depth: 32,
        connection_type: crate::ConnectionType::Lan,
        channels: &channels,
        gfx: false,
        monitors: None,
        redirected_session_id: None,
        redirected_smartcard: false,
        multitransport: 0,
    };
    let initial = mcs::connect_initial(&crate::gcc::conference_create_request(&settings));
    assert!(s.handle(&x224::data(&initial)).unwrap().is_empty());
    let out = s.take_output();
    let gcc = mcs::parse_connect_response(x224::data_payload(&out[0]).unwrap()).unwrap();
    let sd = crate::gcc::parse_conference_create_response(&gcc).unwrap();
    assert_eq!(sd.channel_ids, vec![1004]);

    s.handle(&x224::data(&mcs::erect_domain_request())).unwrap();
    s.handle(&x224::data(&mcs::attach_user_request())).unwrap();
    let out = s.take_output();
    let user = mcs::parse_attach_user_confirm(x224::data_payload(&out[0]).unwrap()).unwrap();
    assert_eq!(user, USER);
    for ch in [USER, connect::IO_CHANNEL, 1004] {
        s.handle(&x224::data(&mcs::channel_join_request(USER, ch)))
            .unwrap();
        let out = s.take_output();
        let joined = mcs::parse_channel_join_confirm(x224::data_payload(&out[0]).unwrap());
        assert_eq!(joined.unwrap(), ch);
    }
    // An unknown channel is refused, not fatal.
    s.handle(&x224::data(&mcs::channel_join_request(USER, 1200)))
        .unwrap();
    let out = s.take_output();
    assert!(mcs::parse_channel_join_confirm(x224::data_payload(&out[0]).unwrap()).is_err());

    let info = crate::pdu::client_info(&crate::pdu::ClientInfo {
        domain: "",
        user: "alice",
        password: "pw",
        auto_reconnect: None,
        performance_flags: 0,
        compression: None,
        rail: false,
        alternate_shell: None,
        working_dir: None,
    });
    let mut events = s.handle(&io(&info)).unwrap();
    assert_eq!(events.len(), 1);
    match events.remove(0) {
        Event::Logon(c) => c,
        e => panic!("expected logon, got {e:?}"),
    }
}

#[test]
fn full_sequence_reaches_active_and_reports_input() {
    let mut s = session();
    let creds = up_to_logon(&mut s);
    assert_eq!(
        (creds.user.as_str(), creds.password.as_str()),
        ("alice", "pw")
    );
    // Nothing is sent before the decision; bitmaps are not sent before activation.
    assert!(s.take_output().is_empty());
    s.accept_logon().unwrap();
    let out = io_out(&mut s);
    assert_eq!(out.len(), 2);
    crate::pdu::process_license(&out[0]).unwrap();
    let (_, body) = crate::pdu::split_share_control(&out[1]).unwrap()[0];
    let demand = crate::pdu::parse_demand_active(body).unwrap();
    assert_eq!((demand.width, demand.height), (800, 600));

    // The client's Confirm Active and finalization, as our client sends them.
    let kb = crate::KeyboardInfo::default();
    let confirm =
        crate::pdu::confirm_active_with(demand.share_id, USER, (800, 600), &kb, 32, false, None);
    assert!(s.handle(&io(&confirm)).unwrap().is_empty());
    assert!(!s.is_active());
    let data = |ty, body: &[u8]| io(&crate::pdu::share_data(demand.share_id, USER, ty, body));
    s.handle(&data(31, &crate::pdu::synchronize())).unwrap();
    s.handle(&data(
        20,
        &crate::pdu::control(crate::pdu::CTRLACTION_COOPERATE),
    ))
    .unwrap();
    s.handle(&data(
        20,
        &crate::pdu::control(crate::pdu::CTRLACTION_REQUEST_CONTROL),
    ))
    .unwrap();
    let events = s.handle(&data(39, &crate::pdu::font_list())).unwrap();
    assert!(matches!(events[..], [Event::Active]));
    assert!(s.is_active());
    // Synchronize, Cooperate, Granted Control, Font Map, in that order.
    let types: Vec<u8> = io_out(&mut s)
        .iter()
        .map(|d| {
            let (_, body) = crate::pdu::split_share_control(d).unwrap()[0];
            crate::pdu::parse_share_data(body).unwrap().0
        })
        .collect();
    assert_eq!(types, [31, 20, 20, 40]);

    // Fast-path input after activation.
    let input = crate::input::fastpath_input(&[crate::InputEvent::mouse_move(5, 6)]);
    match &s.handle(&input).unwrap()[..] {
        [Event::Input(i)] => assert_eq!(
            i[..],
            [ClientInput::Mouse {
                flags: crate::input::PTRFLAGS_MOVE,
                x: 5,
                y: 6
            }]
        ),
        e => panic!("{e:?}"),
    }
    // Refresh Rect beyond the desktop is clipped.
    let refresh = data(33, &crate::pdu::refresh_rect(1000, 700));
    match &s.handle(&refresh).unwrap()[..] {
        [Event::Refresh(r)] => assert_eq!(r[..], [Rect::new(0, 0, 800, 600)]),
        e => panic!("{e:?}"),
    }
    // Suppress Output off and on.
    match &s.handle(&data(35, &[0, 0, 0, 0])).unwrap()[..] {
        [Event::Output { allowed: false, .. }] => {}
        e => panic!("{e:?}"),
    }
    // Bitmaps go out as fast-path PDUs now.
    let px = vec![0u8; 64 * 64 * 4];
    s.send_tiles(&[Tile {
        pixels: &px,
        stride: 64 * 4,
        image_width: 64,
        image_height: 64,
        x: 0,
        y: 0,
        w: 64,
        h: 64,
    }])
    .unwrap();
    let out = s.take_output();
    assert!(!out.is_empty() && out.iter().all(|p| p[0] == 0x00));

    // The client's ultimatum ends the session.
    let bye = x224::data(&mcs::disconnect_provider_ultimatum());
    assert!(matches!(&s.handle(&bye).unwrap()[..], [Event::Closed(_)]));
    assert!(s.is_closed());
}

#[test]
fn static_virtual_channel_round_trips_multi_chunk_messages() {
    let mut s = session();
    let _ = up_to_logon(&mut s);
    assert!(s.has_channel("cliprdr"));
    assert!(s.has_channel("CLIPRDR"));
    assert!(!s.has_channel("rdpdr"));

    s.accept_logon().unwrap();
    let out = io_out(&mut s);
    let (_, body) = crate::pdu::split_share_control(&out[1]).unwrap()[0];
    let demand = crate::pdu::parse_demand_active(body).unwrap();
    let kb = crate::KeyboardInfo::default();
    let confirm =
        crate::pdu::confirm_active_with(demand.share_id, USER, (800, 600), &kb, 32, false, None);
    s.handle(&io(&confirm)).unwrap();
    let data = |ty, body: &[u8]| io(&crate::pdu::share_data(demand.share_id, USER, ty, body));
    s.handle(&data(31, &crate::pdu::synchronize())).unwrap();
    s.handle(&data(
        20,
        &crate::pdu::control(crate::pdu::CTRLACTION_COOPERATE),
    ))
    .unwrap();
    s.handle(&data(
        20,
        &crate::pdu::control(crate::pdu::CTRLACTION_REQUEST_CONTROL),
    ))
    .unwrap();
    let events = s.handle(&data(39, &crate::pdu::font_list())).unwrap();
    assert!(matches!(events[..], [Event::Active]));
    let _ = s.take_output();

    // Server -> client chunked message on channel 1004 ("cliprdr").
    let payload: Vec<u8> = (0..4000u32).map(|i| (i % 251) as u8).collect();
    assert!(s.send_channel("cliprdr", &payload));
    let mut defrag = crate::channel::Defragmenter::default();
    let mut bulk = crate::compress::Decompressor::default();
    let mut reassembled = None;
    for frame in s.take_output() {
        let DomainPdu::SendDataIndication { channel, data } =
            mcs::parse_domain_pdu(x224::data_payload(&frame).unwrap()).unwrap()
        else {
            panic!("expected SendDataIndication");
        };
        assert_eq!(channel, 1004);
        if let Some(msg) = defrag.feed(data, &mut bulk, 1 << 20).unwrap() {
            reassembled = Some(msg);
        }
    }
    assert_eq!(reassembled.unwrap(), payload);

    // Client -> server chunked message reassembles into Event::Channel.
    let chunks = crate::channel::chunk(&payload, true);
    assert_eq!(chunks.len(), 3);
    for (i, c) in chunks.iter().enumerate() {
        let frame = x224::data(&mcs::send_data_request(USER, 1004, c));
        let evs = s.handle(&frame).unwrap();
        if i + 1 < chunks.len() {
            assert!(evs.is_empty());
        } else {
            match &evs[..] {
                [Event::Channel { name, data }] => {
                    assert_eq!(name, "cliprdr");
                    assert_eq!(data, &payload);
                }
                other => panic!("expected Event::Channel, got {other:?}"),
            }
        }
    }
}

#[test]
fn rejected_logon_sends_error_info_and_disconnects() {
    let mut s = session();
    let _ = up_to_logon(&mut s);
    s.reject_logon(spdu::ERRINFO_SERVER_DENIED_CONNECTION);
    let out = s.take_output();
    assert_eq!(out.len(), 2);
    let payload = x224::data_payload(&out[0]).unwrap();
    let DomainPdu::SendDataIndication { data, .. } = mcs::parse_domain_pdu(payload).unwrap() else {
        panic!("expected Set Error Info");
    };
    let (_, body) = crate::pdu::split_share_control(data).unwrap()[0];
    let (ty, code) = crate::pdu::parse_share_data(body).unwrap();
    assert_eq!((ty, code), (47, &[7, 0, 0, 0][..]));
    assert!(matches!(
        mcs::parse_domain_pdu(x224::data_payload(&out[1]).unwrap()).unwrap(),
        DomainPdu::DisconnectProviderUltimatum { .. }
    ));
    assert!(s.is_closed());
    // No Demand Active can follow, and later input is dropped.
    assert!(s.accept_logon().is_err());
    let input = crate::input::fastpath_input(&[crate::InputEvent::mouse_move(1, 1)]);
    assert!(s.handle(&input).unwrap().is_empty());
}

#[test]
fn out_of_order_pdus_are_errors() {
    let mut s = session();
    // Attach User before Connect Initial.
    assert!(s.handle(&x224::data(&mcs::attach_user_request())).is_err());
    // Input before logon.
    let mut s = session();
    let _ = up_to_logon(&mut s);
    let input = crate::input::fastpath_input(&[crate::InputEvent::mouse_move(1, 1)]);
    assert!(s.handle(&input).is_err());
    // A client whose core data names another protocol (3.3.5.3.3).
    let mut s = ServerSession::new(SessionConfig {
        width: 800,
        height: 600,
        requested_protocols: PROTOCOL_SSL,
        selected_protocol: PROTOCOL_HYBRID,
        compression: true,
    });
    let kb = crate::KeyboardInfo::default();
    let settings = crate::gcc::ClientSettings {
        width: 800,
        height: 600,
        keyboard: &kb,
        client_name: "T",
        selected_protocol: PROTOCOL_SSL,
        scale: 100,
        color_depth: 32,
        connection_type: crate::ConnectionType::Lan,
        channels: &[],
        gfx: false,
        monitors: None,
        redirected_session_id: None,
        redirected_smartcard: false,
        multitransport: 0,
    };
    let initial = mcs::connect_initial(&crate::gcc::conference_create_request(&settings));
    assert!(s.handle(&x224::data(&initial)).is_err());
}

/// Where the capability set of type `ty` starts in a Confirm Active PDU.
fn capability(confirm: &[u8], ty: u16, len: u16) -> usize {
    let head = [ty.to_le_bytes(), len.to_le_bytes()].concat();
    let at: Vec<usize> = (0..confirm.len() - 4)
        .filter(|&i| confirm[i..i + 4] == head)
        .collect();
    assert_eq!(at.len(), 1, "capability set {ty}");
    at[0]
}

/// What a session sends for one flat and one noisy tile to a client whose
/// Confirm Active went through `edit`: the flags of each bitmap, the first
/// byte of the first one's data, and whether any update was fragmented.
fn bitmaps(compression: bool, edit: impl Fn(&mut Vec<u8>)) -> (Vec<u16>, u8, bool) {
    let mut s = session();
    s.cfg.compression = compression;
    let _ = up_to_logon(&mut s);
    s.accept_logon().unwrap();
    let out = io_out(&mut s);
    let (_, body) = crate::pdu::split_share_control(&out[1]).unwrap()[0];
    let share = crate::pdu::parse_demand_active(body).unwrap().share_id;
    let kb = crate::KeyboardInfo::default();
    let mut confirm =
        crate::pdu::confirm_active_with(share, USER, (800, 600), &kb, 32, false, None);
    edit(&mut confirm);
    s.handle(&io(&confirm)).unwrap();
    s.handle(&io(&crate::pdu::share_data(
        share,
        USER,
        39,
        &crate::pdu::font_list(),
    )))
    .unwrap();
    assert!(s.is_active());
    s.take_output();

    let mut seed = 1u32;
    let px: Vec<u8> = (0..128 * 64 * 4)
        .map(|i| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            // The left tile is flat.
            if i / 4 % 128 < 64 { 0x40 } else { seed as u8 }
        })
        .collect();
    let tile = |x| Tile {
        pixels: &px,
        stride: 128 * 4,
        image_width: 128,
        image_height: 64,
        x,
        y: 0,
        w: 64,
        h: 64,
    };
    s.send_tiles(&[tile(0), tile(64)]).unwrap();
    let pdus = s.take_output();
    assert!(pdus.iter().all(|p| p.len() <= 0x3FFF));

    let mut fb = crate::Framebuffer::new(128, 64);
    let mut reassembler = crate::fastpath::Reassembler::default();
    let mut bulk = Decompressor::default();
    let mut flags = Vec::new();
    let mut first = None;
    for p in &pdus {
        for (_, data) in reassembler.feed(p, &mut bulk).unwrap() {
            crate::codec::draw_bitmap_update(&data, &mut fb, &mut Vec::new()).unwrap();
            let mut at = 4;
            while at < data.len() {
                let field = |o: usize| u16::from_le_bytes([data[at + o], data[at + o + 1]]);
                flags.push(field(14));
                first.get_or_insert(data[at + 18]);
                at += 18 + usize::from(field(16));
            }
        }
    }
    let want: Vec<u32> = px
        .as_chunks::<4>()
        .0
        .iter()
        .map(|p| u32::from_le_bytes(*p) & 0x00FF_FFFF)
        .collect();
    assert!(fb.pixels == want, "the picture arrives as it was");
    let fragmented = pdus.iter().any(|p| p[3] >> 4 != 0);
    (flags, first.unwrap(), fragmented)
}

#[test]
fn bitmaps_are_sent_the_way_the_client_takes_them() {
    const COMPRESSED: u16 = 0x0001;
    const NO_HEADER: u16 = 0x0400;
    let as_is = |_: &mut Vec<u8>| {};
    // FormatHeader (MS-RDPEGDI 2.2.2.5.1): RLE 0x10, no alpha plane 0x20.
    let (flags, format, _) = bitmaps(true, as_is);
    assert_eq!((flags[0], format), (COMPRESSED | NO_HEADER, 0x30));
    // extraFlags of the General Capability Set without
    // NO_BITMAP_COMPRESSION_HDR: TS_CD_HEADER comes with the data.
    let (flags, _, _) = bitmaps(true, |c| {
        let at = capability(c, 1, 24) + 14;
        c[at + 1] &= !0x04;
    });
    assert_eq!(flags[0], COMPRESSED);
    // drawingFlags of the Bitmap Capability Set without
    // DRAW_ALLOW_SKIP_ALPHA: still compressed, with an alpha plane.
    let (flags, format, _) = bitmaps(true, |c| {
        let at = capability(c, 2, 28) + 23;
        assert_eq!(c[at], 0x08);
        c[at] = 0;
    });
    assert_eq!((flags[0], format), (COMPRESSED | NO_HEADER, 0x10));
    // Compression switched off: a 64 x 64 bitmap needs two fragments, unless
    // the client sent no Multifragment Update Capability Set (type 26).
    let (flags, _, fragmented) = bitmaps(false, as_is);
    assert!(flags == [0, 0] && fragmented);
    let (flags, _, fragmented) = bitmaps(false, |c| {
        let at = capability(c, 26, 8);
        c[at] = 0xFF;
    });
    assert!(flags == [0; 4] && !fragmented, "{flags:?} {fragmented}");
}
