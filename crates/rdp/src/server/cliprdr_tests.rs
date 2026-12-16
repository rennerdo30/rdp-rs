use super::*;

#[derive(Default)]
struct FakeHost {
    seq: u32,
    text: Option<String>,
    png: Option<Vec<u8>>,
    dib: Option<Vec<u8>>,
    writes: Vec<String>,
    png_writes: Vec<Vec<u8>>,
    dib_writes: Vec<Vec<u8>>,
    busy: u32,
}

impl FakeHost {
    fn user_copies_text(&mut self, text: &str) {
        self.seq += 1;
        self.text = Some(text.to_string());
        self.png = None;
        self.dib = None;
    }

    fn user_copies_png(&mut self, png: Vec<u8>) {
        self.seq += 1;
        self.text = None;
        self.png = Some(png);
        self.dib = None;
    }
}

impl HostClipboard for FakeHost {
    fn sequence(&mut self) -> u32 {
        self.seq
    }

    fn available(&mut self) -> LocalFormats {
        LocalFormats {
            text: self.text.is_some(),
            png: self.png.is_some(),
            dib: self.dib.is_some(),
            files: false,
        }
    }

    fn read_text(&mut self) -> Option<String> {
        self.text.clone()
    }

    fn write_text(&mut self, text: &str) -> bool {
        self.seq += 1;
        if self.busy > 0 {
            self.busy -= 1;
            return false;
        }
        self.text = Some(text.to_string());
        self.png = None;
        self.dib = None;
        self.writes.push(text.to_string());
        true
    }

    fn read_png(&mut self) -> Option<Vec<u8>> {
        self.png.clone()
    }

    fn write_png(&mut self, png: &[u8]) -> bool {
        self.seq += 1;
        if self.busy > 0 {
            self.busy -= 1;
            return false;
        }
        self.text = None;
        self.png = Some(png.to_vec());
        self.dib = None;
        self.png_writes.push(png.to_vec());
        true
    }

    fn read_dib(&mut self) -> Option<Vec<u8>> {
        self.dib.clone()
    }

    fn write_dib(&mut self, dib: &[u8]) -> bool {
        self.seq += 1;
        if self.busy > 0 {
            self.busy -= 1;
            return false;
        }
        self.text = None;
        self.png = None;
        self.dib = Some(dib.to_vec());
        self.dib_writes.push(dib.to_vec());
        true
    }
}

fn handshake(host: &mut FakeHost, long_names: bool) -> ServerCliprdr {
    let mut s = ServerCliprdr::new(true);
    let init = s.start(host);
    assert_eq!(init.len(), 2);
    assert_eq!(init[0], capabilities(CB_USE_LONG_FORMAT_NAMES));
    assert_eq!(init[1], pdu(CB_MONITOR_READY, 0, &[]));
    let flags = if long_names {
        CB_USE_LONG_FORMAT_NAMES
    } else {
        0
    };
    assert!(s.handle(&capabilities(flags), host).unwrap().is_empty());
    s
}

#[test]
fn client_text_reaches_host_without_echo() {
    let mut host = FakeHost::default();
    let mut s = handshake(&mut host, true);

    let out = s
        .handle(&format_list(&[(CF_UNICODETEXT, "")], true), &mut host)
        .unwrap();
    assert_eq!(
        out,
        vec![
            pdu(CB_FORMAT_LIST_RESPONSE, CB_RESPONSE_OK, &[]),
            format_data_request(CF_UNICODETEXT),
        ]
    );
    let resp = pdu(
        CB_FORMAT_DATA_RESPONSE,
        CB_RESPONSE_OK,
        &utf16le_z("hello mac"),
    );
    assert!(s.handle(&resp, &mut host).unwrap().is_empty());
    assert_eq!(host.writes, ["hello mac"]);
    assert!(s.tick(&mut host).is_empty(), "own write must not echo back");
}

#[test]
fn host_copy_announces_and_serves_text_and_png() {
    let mut host = FakeHost::default();
    let mut s = handshake(&mut host, true);
    // Client finishes init with an empty format list.
    assert_eq!(
        s.handle(&format_list(&[], true), &mut host).unwrap(),
        vec![pdu(CB_FORMAT_LIST_RESPONSE, CB_RESPONSE_OK, &[])]
    );

    // Host copies text.
    host.user_copies_text("from mac");
    let announced = s.tick(&mut host);
    assert_eq!(announced, vec![format_list(&[(CF_UNICODETEXT, "")], true)]);
    assert!(s.tick(&mut host).is_empty(), "announced once");

    let served = s
        .handle(&format_data_request(CF_UNICODETEXT), &mut host)
        .unwrap();
    assert_eq!(
        served,
        vec![pdu(
            CB_FORMAT_DATA_RESPONSE,
            CB_RESPONSE_OK,
            &utf16le_z("from mac")
        )]
    );

    // Host copies a PNG image.
    let png_bytes = vec![0x89, b'P', b'N', b'G', 1, 2, 3];
    host.user_copies_png(png_bytes.clone());
    let announced = s.tick(&mut host);
    assert_eq!(
        announced,
        vec![format_list(&[(LOCAL_PNG_ID, PNG_FORMAT)], true)]
    );
    let served = s
        .handle(&format_data_request(LOCAL_PNG_ID), &mut host)
        .unwrap();
    assert_eq!(
        served,
        vec![pdu(CB_FORMAT_DATA_RESPONSE, CB_RESPONSE_OK, &png_bytes)]
    );
}

#[test]
fn initial_host_clipboard_is_announced_when_client_starts_empty() {
    let mut host = FakeHost::default();
    host.user_copies_text("already on mac");
    let mut s = handshake(&mut host, true);
    let out = s.handle(&format_list(&[], true), &mut host).unwrap();
    assert_eq!(
        out,
        vec![
            pdu(CB_FORMAT_LIST_RESPONSE, CB_RESPONSE_OK, &[]),
            format_list(&[(CF_UNICODETEXT, "")], true),
        ]
    );
}

#[test]
fn client_image_prefers_png_and_falls_back_to_dib() {
    let mut host = FakeHost::default();
    let mut s = handshake(&mut host, true);

    let out = s
        .handle(
            &format_list(&[(CF_DIB, ""), (0xC055, "PNG")], true),
            &mut host,
        )
        .unwrap();
    assert_eq!(
        out,
        vec![
            pdu(CB_FORMAT_LIST_RESPONSE, CB_RESPONSE_OK, &[]),
            format_data_request(0xC055),
        ]
    );
    // Client fails PNG -> server falls back to CF_DIB.
    let fallback = s
        .handle(
            &pdu(CB_FORMAT_DATA_RESPONSE, CB_RESPONSE_FAIL, &[]),
            &mut host,
        )
        .unwrap();
    assert_eq!(fallback, vec![format_data_request(CF_DIB)]);

    let dib_bytes = vec![40, 0, 0, 0, 1, 0, 0, 0];
    assert!(
        s.handle(
            &pdu(CB_FORMAT_DATA_RESPONSE, CB_RESPONSE_OK, &dib_bytes),
            &mut host
        )
        .unwrap()
        .is_empty()
    );
    assert_eq!(host.dib_writes, vec![dib_bytes]);
    assert!(s.tick(&mut host).is_empty());
}

#[test]
fn stale_client_response_is_discarded_after_newer_copy() {
    let mut host = FakeHost::default();
    let mut s = handshake(&mut host, true);

    // First copy from client.
    s.handle(&format_list(&[(CF_UNICODETEXT, "")], true), &mut host)
        .unwrap();
    // Second copy arrives before the first response.
    s.handle(&format_list(&[(CF_UNICODETEXT, "")], true), &mut host)
        .unwrap();

    // First response arrives: stale, discarded.
    s.handle(
        &pdu(CB_FORMAT_DATA_RESPONSE, CB_RESPONSE_OK, &utf16le_z("old")),
        &mut host,
    )
    .unwrap();
    assert!(host.writes.is_empty());

    // Second response arrives: written.
    s.handle(
        &pdu(CB_FORMAT_DATA_RESPONSE, CB_RESPONSE_OK, &utf16le_z("new")),
        &mut host,
    )
    .unwrap();
    assert_eq!(host.writes, ["new"]);
}

#[test]
fn disabled_clipboard_exchanges_nothing() {
    let mut host = FakeHost::default();
    host.user_copies_text("secret");
    let mut s = ServerCliprdr::new(false);
    assert!(s.start(&mut host).is_empty());
    assert_eq!(
        s.handle(&format_list(&[(CF_UNICODETEXT, "")], false), &mut host)
            .unwrap(),
        vec![pdu(CB_FORMAT_LIST_RESPONSE, CB_RESPONSE_OK, &[])]
    );
    assert_eq!(
        s.handle(&format_data_request(CF_UNICODETEXT), &mut host)
            .unwrap(),
        vec![pdu(CB_FORMAT_DATA_RESPONSE, CB_RESPONSE_FAIL, &[])]
    );
    assert!(s.tick(&mut host).is_empty());
    assert!(host.writes.is_empty());
}

#[test]
fn short_format_names_work_without_long_flag() {
    let mut host = FakeHost::default();
    let mut s = handshake(&mut host, false);

    let out = s
        .handle(&format_list(&[(CF_UNICODETEXT, "")], false), &mut host)
        .unwrap();
    assert_eq!(
        out,
        vec![
            pdu(CB_FORMAT_LIST_RESPONSE, CB_RESPONSE_OK, &[]),
            format_data_request(CF_UNICODETEXT),
        ]
    );
    host.user_copies_text("short");
    let announced = s.tick(&mut host);
    assert_eq!(announced, vec![format_list(&[(CF_UNICODETEXT, "")], false)]);
}

#[test]
fn busy_host_clipboard_retries_on_tick() {
    let mut host = FakeHost {
        busy: 2,
        ..Default::default()
    };
    let mut s = handshake(&mut host, true);

    s.handle(&format_list(&[(CF_UNICODETEXT, "")], true), &mut host)
        .unwrap();
    s.handle(
        &pdu(CB_FORMAT_DATA_RESPONSE, CB_RESPONSE_OK, &utf16le_z("retry")),
        &mut host,
    )
    .unwrap();
    assert!(host.writes.is_empty());
    assert!(s.tick(&mut host).is_empty());
    assert!(s.tick(&mut host).is_empty());
    assert_eq!(host.writes, ["retry"]);
    assert!(s.tick(&mut host).is_empty());
}
