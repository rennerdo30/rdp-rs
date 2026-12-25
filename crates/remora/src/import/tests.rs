//! Import tests. Every fixture is built here; no real mRemoteNG or RDCMan
//! file from this PC is ever read (they hold credentials).

use std::num::NonZeroU32;

use aes_gcm::aead::AeadInOut;
use aes_gcm::aes::Aes256;
use aes_gcm::aes::cipher::consts::U16;
use aes_gcm::{AesGcm, KeyInit, Nonce};
use zeroize::Zeroizing;

use super::*;

/// A DPAPI stand-in: blobs that start with `ME:` are this user's.
struct FakeDpapi;

impl Dpapi for FakeDpapi {
    fn unprotect(&self, blob: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        blob.strip_prefix(b"ME:")
            .map(|p| Zeroizing::new(p.to_vec()))
    }
}

fn b64(data: &[u8]) -> String {
    rdp::gateway::ws::base64_encode(data)
}

fn iters(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).unwrap()
}

/// mRemoteNG's AES-GCM encryption (fixed salt and nonce: tests only).
fn seal(plain: &str, master: &str, iterations: u32) -> String {
    let (salt, nonce) = ([7u8; 16], [9u8; 16]);
    let master: Vec<u8> = master.chars().map(|c| c as u8).collect();
    let mut key = [0u8; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA1,
        iters(iterations),
        &salt,
        &master,
        &mut key,
    );
    let aead = AesGcm::<Aes256, U16>::new_from_slice(&key).unwrap();
    let mut buf = plain.as_bytes().to_vec();
    aead.encrypt_in_place(
        &Nonce::<U16>::try_from(&nonce[..]).unwrap(),
        &salt,
        &mut buf,
    )
    .unwrap();
    b64(&[&salt[..], &nonce[..], &buf[..]].concat())
}

fn by_name<'a>(i: &'a Imported, name: &str) -> &'a crate::store::Connection {
    i.connections
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no connection {name}"))
}

fn by_path<'a>(i: &'a Imported, path: &str) -> &'a crate::store::Group {
    i.groups
        .iter()
        .find(|g| g.path == path)
        .unwrap_or_else(|| panic!("no group {path}"))
}

// --- mRemoteNG ---------------------------------------------------------------

#[test]
fn mremoteng_crypto_matches_mremoteng_own_test_files() {
    // Root `Protected` values of mRemoteNGTests/Resources/confCons_v2_6.xml,
    // confCons_v2_6_passwordis_Password.xml and confCons_v2_6_5k-iterations.xml
    // (github.com/mRemoteNG/mRemoteNG), with the masters those tests use.
    let cases = [
        (
            "8LmIO3+MWBY0zTmfjfOEdCGxhTAwnlohb1veTGNZFt6lAYvY2UOzWyjVzkx6V93smpbP0ZOuexN15u7rvwJEjawC",
            "mR3m",
            1000,
            &b"ThisIsNotProtected"[..],
        ),
        (
            "e/T6ajrPtNNlHreSeD4QBqToTuiqtNACKiPJv7vU+l6TWCu9JNsmL+Y8lJ4aTl5YVcstXpQjxsZ9i8+YV4Gs",
            "Password",
            1000,
            b"ThisIsProtected",
        ),
        (
            "Z1IOT8h7neJ5V7es5Iv63A2WsDG6QWl10F/Rb9ljKxvCseEITty1BfMNgiaVPfm7w61uabQKqu2waDCXUpLo1OZW",
            "mR3m",
            5000,
            b"ThisIsNotProtected",
        ),
    ];
    for (value, master, n, plain) in cases {
        let out = mremoteng::decrypt(value, master, iters(n)).expect("decrypts");
        assert_eq!(out.as_slice(), plain);
        assert!(mremoteng::decrypt(value, "wrong", iters(n)).is_none());
        assert!(mremoteng::decrypt(value, master, iters(n + 1)).is_none());
    }
}

#[test]
fn mremoteng_master_bytes_are_one_per_character_not_utf8() {
    // Made with Python's `cryptography` and hashlib: PBKDF2 over the
    // Latin-1 bytes of "Mäster", salt 00..0f, nonce 10..1f, plaintext "Grüße".
    let v = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh+Nhx0gg3V/sxH3ZRS+PyuKRxvBHYEmcQ==";
    let out = mremoteng::decrypt(v, "Mäster", iters(1000)).unwrap();
    assert_eq!(std::str::from_utf8(&out).unwrap(), "Grüße");
    // A character BouncyCastle cannot turn into one byte never matches.
    assert!(mremoteng::decrypt(v, "Mäster€", iters(1000)).is_none());
}

fn mrng_nodes(master: &str) -> String {
    let work = seal("work-pw", master, 1000);
    let own = seal("own-pw", master, 1000);
    format!(
        r#"
  <Node Name="Work" Type="Container" Username="admin" Domain="CORP" Password="{work}" Protocol="RDP" Resolution="FitToWindow" RedirectClipboard="true" RedirectSound="BringToThisComputer" RDGatewayUsageMethod="Always" RDGatewayHostname="gw.corp">
    <Node Name="Servers/Prod" Type="Container" Protocol="SSH2" InheritUsername="true" InheritPassword="true" InheritDomain="true" InheritRDGatewayUsageMethod="true" InheritRDGatewayHostname="true" InheritRedirectClipboard="true" InheritRedirectSound="true">
      <Node Name="db1" Type="Connection" Hostname="db1.corp" Port="3390" Protocol="RDP" InheritUsername="true" InheritPassword="true" InheritDomain="true" InheritRDGatewayUsageMethod="true" InheritRDGatewayHostname="true" InheritRedirectClipboard="true" InheritRedirectSound="true" Resolution="Res1280x1024" RedirectPrinters="True" RedirectAudioCapture="true"/>
      <Node Name="ssh1" Type="Connection" Hostname="ssh1" Protocol="SSH2"/>
      <Node Name="inherits-ssh" Type="Connection" Hostname="x" Protocol="RDP" InheritProtocol="true"/>
    </Node>
    <Node Name="own" Type="Connection" Hostname="own.corp" Username="bob@corp" Domain="X" Password="{own}" Protocol="RDP" Port="0" Resolution="SmartSize" RedirectSound="LeaveAtRemoteComputer" RedirectSmartCards="true" RDGatewayUsageMethod="Never" RDGatewayHostname="gw.ignored"/>
  </Node>
  <Node Name="vnc" Type="Connection" Hostname="v" Protocol="VNC"/>
  <Node Name="" Type="Connection" Hostname="bare" Protocol="RDP" Username="u" Domain="D" InheritUsername="true" InheritPassword="true"/>
"#
    )
}

fn mrng_file(master: &str, root_attrs: &str, body: &str) -> Vec<u8> {
    let protected = seal(
        if master == "mR3m" {
            "ThisIsNotProtected"
        } else {
            "ThisIsProtected"
        },
        master,
        1000,
    );
    format!(
        "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<mrng:Connections xmlns:mrng=\"http://mremoteng.org\" \
         Name=\"Connections\" Export=\"false\" EncryptionEngine=\"AES\" BlockCipherMode=\"GCM\" \
         KdfIterations=\"1000\" Protected=\"{protected}\" {root_attrs}>{body}</mrng:Connections>"
    )
    .into_bytes()
}

fn check_mrng_tree(i: &Imported, with_passwords: bool) {
    let pw = |s: &str| with_passwords.then(|| s.to_string());
    // Everything sits in one group named after the app.
    assert!(i.groups.iter().any(|g| g.path == "mRemoteNG"));
    let work = by_path(i, "mRemoteNG/Work");
    assert_eq!(
        (work.user.as_str(), work.password.clone()),
        ("CORP\\admin", pw("work-pw"))
    );
    // A container that inherits gets the effective values; '/' in a name
    // does not split the path.
    let prod = by_path(i, "mRemoteNG/Work/Servers-Prod");
    assert_eq!(
        (prod.user.as_str(), prod.password.clone()),
        ("CORP\\admin", pw("work-pw"))
    );

    let db1 = by_name(i, "db1");
    assert_eq!(db1.group, "mRemoteNG/Work/Servers-Prod");
    assert_eq!((db1.host.as_str(), db1.port), ("db1.corp", 3390));
    assert!(db1.inherit.credentials && db1.user.is_empty() && db1.password.is_none());
    assert_eq!(db1.gateway, "gw.corp");
    assert_eq!((db1.width, db1.height), (1280, 1024));
    let o = &db1.options;
    assert!(o.clipboard && o.sound && o.printers && o.microphone && !o.smart_cards);

    let own = by_name(i, "own");
    assert_eq!(own.group, "mRemoteNG/Work");
    assert_eq!((own.user.as_str(), own.port), ("bob@corp", 3389));
    assert_eq!(own.password, pw("own-pw"));
    assert!(!own.inherit.credentials);
    assert_eq!((own.width, own.height, own.gateway.as_str()), (0, 0, ""));
    assert!(own.options.smart_cards && !own.options.sound && !own.options.clipboard);

    let bare = by_name(i, "bare");
    assert_eq!(
        (bare.group.as_str(), bare.user.as_str()),
        ("mRemoteNG", ""),
        "top level: the app's group"
    );
    assert!(!bare.inherit.credentials);

    // SSH entries come over as SSH connections (RDP-87); VNC does not.
    let ssh1 = by_name(i, "ssh1");
    assert_eq!(ssh1.protocol, crate::store::Protocol::Ssh);
    assert_eq!((ssh1.host.as_str(), ssh1.port), ("ssh1", 22));
    assert_eq!(ssh1.group, "mRemoteNG/Work/Servers-Prod");
    assert_eq!(ssh1.password, None);
    assert_eq!(
        by_name(i, "inherits-ssh").protocol,
        crate::store::Protocol::Ssh,
        "the protocol is inherited from the container"
    );
    assert_eq!(by_name(i, "db1").protocol, crate::store::Protocol::Rdp);
    assert_eq!(i.connections.len(), 5);
    assert_eq!(i.report.not_rdp, 1, "vnc");
}

#[test]
fn mremoteng_default_master_imports_tree_with_inheritance() {
    let file = mrng_file(
        "mR3m",
        r#"FullFileEncryption="false" ConfVersion="2.8""#,
        &mrng_nodes("mR3m"),
    );
    let p = probe(&file).unwrap();
    assert_eq!(
        p,
        Probe {
            format: Format::MRemoteNg,
            needs_password: false
        }
    );
    let i = read(&file, "", &FakeDpapi).unwrap();
    check_mrng_tree(&i, true);
    assert!(i.report.unreadable.is_empty());
}

#[test]
fn mremoteng_custom_master_is_asked_and_checked() {
    let file = mrng_file("s3cret!", r#"ConfVersion="2.7""#, &mrng_nodes("s3cret!"));
    assert!(probe(&file).unwrap().needs_password);
    assert!(
        read(&file, "", &FakeDpapi)
            .unwrap_err()
            .contains("Enter the mRemoteNG master password")
    );
    assert!(
        read(&file, "mR3m", &FakeDpapi)
            .unwrap_err()
            .contains("Wrong mRemoteNG master password")
    );
    check_mrng_tree(&read(&file, "s3cret!", &FakeDpapi).unwrap(), true);
}

#[test]
fn mremoteng_full_file_encryption() {
    for master in ["mR3m", "s3cret!"] {
        let body = seal(&mrng_nodes(master), master, 1000);
        let file = mrng_file(
            master,
            r#"FullFileEncryption="True" ConfVersion="2.6""#,
            &body,
        );
        let typed = if master == "mR3m" { "" } else { master };
        check_mrng_tree(&read(&file, typed, &FakeDpapi).unwrap(), true);
    }
}

#[test]
fn mremoteng_other_ciphers_import_without_passwords() {
    for attrs in [
        r#"EncryptionEngine="Serpent" ConfVersion="2.8""#,
        r#"BlockCipherMode="EAX" ConfVersion="2.8""#,
        r#"ConfVersion="2.5""#,
    ] {
        // Later attributes of the same name would be invalid XML; replace.
        let file = String::from_utf8(mrng_file("mR3m", "", &mrng_nodes("mR3m"))).unwrap();
        let file = file
            .replace(r#"EncryptionEngine="AES""#, "")
            .replace(r#"BlockCipherMode="GCM""#, "")
            .replace("<mrng:Connections ", &format!("<mrng:Connections {attrs} "));
        assert!(!probe(file.as_bytes()).unwrap().needs_password, "{attrs}");
        let i = read(file.as_bytes(), "", &FakeDpapi).unwrap();
        check_mrng_tree(&i, false);
        // The work password is stored once (the inheriting container shares it).
        assert_eq!(
            i.report.unreadable.get(&Unreadable::Cipher),
            Some(&2),
            "{attrs}"
        );
    }
    let file = String::from_utf8(mrng_file(
        "mR3m",
        r#"FullFileEncryption="true" ConfVersion="2.8""#,
        "x",
    ))
    .unwrap()
    .replace(r#"EncryptionEngine="AES""#, r#"EncryptionEngine="Twofish""#);
    assert!(
        read(file.as_bytes(), "", &FakeDpapi)
            .unwrap_err()
            .contains("cipher")
    );
}

#[test]
fn mremoteng_dpapi_key_protection() {
    let me = |s: &str| b64(&[b"ME:", s.as_bytes()].concat());
    let body = format!(
        r#"<Node Name="a" Type="Connection" Hostname="a" Protocol="RDP" Username="u" Password="{}"/>
           <Node Name="b" Type="Connection" Hostname="b" Protocol="RDP" Username="u" Password="{}"/>"#,
        me("pw-a"),
        b64(b"SOMEONE-ELSE")
    );
    let xml = format!(
        r#"<mrng:Connections xmlns:mrng="x" KeyProtection="Dpapi" Protected="{}" ConfVersion="2.9">{body}</mrng:Connections>"#,
        me("ThisIsNotProtected")
    );
    assert!(!probe(xml.as_bytes()).unwrap().needs_password);
    let i = read(xml.as_bytes(), "", &FakeDpapi).unwrap();
    assert_eq!(by_name(&i, "a").password.as_deref(), Some("pw-a"));
    assert_eq!(by_name(&i, "b").password, None);
    assert_eq!(i.report.unreadable.get(&Unreadable::OtherUser), Some(&1));
}

#[test]
fn mremoteng_damaged_values_do_not_panic() {
    let body = r#"<Node Name="a" Hostname="a" Password="!!notbase64" Port="99999" Resolution="Resx"/>
                  <Node Name="b" Hostname="b" Password="AAAA"/>"#;
    let file = mrng_file("mR3m", r#"ConfVersion="2.8""#, body);
    let i = read(&file, "", &FakeDpapi).unwrap();
    assert_eq!(i.connections.len(), 2);
    assert_eq!(by_name(&i, "a").port, 3389);
    assert_eq!(i.report.unreadable.get(&Unreadable::Damaged), Some(&2));
}

// --- RDCMan ------------------------------------------------------------------

fn me16(s: &str) -> String {
    let mut blob = b"ME:".to_vec();
    blob.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
    blob.extend([0, 0]); // a trailing NUL, as some writers add
    b64(&blob)
}

fn rdg3() -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<RDCMan programVersion="2.93" schemaVersion="3">
  <file>
    <credentialsProfiles>
      <credentialsProfile inherit="None">
        <profileName scope="Local">ops</profileName>
        <userName>operator</userName>
        <password>{ops}</password>
        <domain>LAB</domain>
      </credentialsProfile>
    </credentialsProfiles>
    <properties><expanded>True</expanded><name>Lab</name></properties>
    <logonCredentials inherit="None">
      <profileName scope="Local">Custom</profileName>
      <userName>root-user</userName>
      <password>{root}</password>
      <domain>LAB</domain>
    </logonCredentials>
    <localResources inherit="None">
      <audioRedirection>Client</audioRedirection>
      <audioCaptureRedirection>Record</audioCaptureRedirection>
      <redirectClipboard>True</redirectClipboard>
      <redirectPrinters>False</redirectPrinters>
      <redirectSmartCards>True</redirectSmartCards>
    </localResources>
    <smartGroup><properties><name>All</name></properties></smartGroup>
    <group>
      <properties><name>Web</name></properties>
      <logonCredentials inherit="None"><profileName scope="File">OPS</profileName></logonCredentials>
      <gatewaySettings inherit="None"><enabled>True</enabled><hostName>gw.lab</hostName></gatewaySettings>
      <server>
        <properties><displayName>Web 1</displayName><name>web1.lab:3391</name></properties>
        <remoteDesktop inherit="None"><size>1600 x 900</size><sameSizeAsClientArea>False</sameSizeAsClientArea><fullScreen>False</fullScreen></remoteDesktop>
      </server>
      <server>
        <properties><name>web2.lab</name></properties>
        <logonCredentials inherit="FromParent" />
        <connectionSettings inherit="None"><port>4000</port></connectionSettings>
        <localResources inherit="None"><audioRedirection>NoSound</audioRedirection></localResources>
        <gatewaySettings inherit="None"><enabled>False</enabled><hostName>gw.lab</hostName></gatewaySettings>
        <remoteDesktop inherit="None"><size>1600 x 900</size><sameSizeAsClientArea>True</sameSizeAsClientArea></remoteDesktop>
      </server>
      <serverRef ref="x" />
    </group>
    <group>
      <properties><name>Other</name></properties>
      <server>
        <properties><name>away.lab</name></properties>
        <logonCredentials inherit="None"><profileName scope="Local">Custom</profileName><userName>me</userName><password>{other}</password><domain /></logonCredentials>
      </server>
      <server>
        <properties><name>global.lab</name></properties>
        <logonCredentials inherit="None"><profileName scope="Global">corp</profileName></logonCredentials>
      </server>
    </group>
    <group>
      <properties><name>Cert</name></properties>
      <encryptionSettings inherit="None"><encryptionMethod>Certificate</encryptionMethod><credentialName>c</credentialName><credentialData>AB12</credentialData></encryptionSettings>
      <server>
        <properties><name>cert.lab</name></properties>
        <logonCredentials inherit="None"><profileName scope="Local">Custom</profileName><userName>c</userName><password>{cert}</password><domain>D</domain></logonCredentials>
      </server>
    </group>
  </file>
  <connected /><favorites /><recentlyUsed />
</RDCMan>"#,
        ops = me16("ops-pw"),
        root = me16("root-pw"),
        other = b64(b"OTHER-USER-BLOB"),
        cert = b64(b"rsa"),
    )
}

#[test]
fn rdcman_schema3_groups_profiles_and_settings() {
    let file = rdg3();
    assert_eq!(
        probe(file.as_bytes()).unwrap(),
        Probe {
            format: Format::RdcMan,
            needs_password: false
        }
    );
    let i = read(file.as_bytes(), "", &FakeDpapi).unwrap();
    let lab = by_path(&i, "Lab");
    assert_eq!(
        (lab.user.as_str(), lab.password.as_deref()),
        ("LAB\\root-user", Some("root-pw"))
    );
    // A file credential profile, matched without regard to case.
    let web = by_path(&i, "Lab/Web");
    assert_eq!(
        (web.user.as_str(), web.password.as_deref()),
        ("LAB\\operator", Some("ops-pw"))
    );

    let w1 = by_name(&i, "Web 1");
    assert_eq!(
        (w1.host.as_str(), w1.port, w1.group.as_str()),
        ("web1.lab", 3391, "Lab/Web")
    );
    assert!(w1.inherit.credentials && w1.password.is_none());
    assert_eq!(w1.gateway, "gw.lab");
    assert_eq!((w1.width, w1.height), (1600, 900));
    let o = &w1.options;
    assert!(o.sound && o.microphone && o.clipboard && o.smart_cards && !o.printers);

    let w2 = by_name(&i, "web2.lab");
    assert_eq!(w2.port, 4000);
    assert!(w2.inherit.credentials);
    assert_eq!((w2.width, w2.height, w2.gateway.as_str()), (0, 0, ""));
    // Its own localResources replace the file's as a whole.
    assert!(!w2.options.sound && !w2.options.clipboard);

    let away = by_name(&i, "away.lab");
    assert!(!away.inherit.credentials);
    assert_eq!((away.user.as_str(), away.password.as_deref()), ("me", None));
    let global = by_name(&i, "global.lab");
    assert_eq!(
        (global.user.as_str(), global.password.as_deref()),
        ("", None)
    );
    assert_eq!(by_name(&i, "cert.lab").password, None);

    assert_eq!(
        i.connections.len(),
        5,
        "smartGroup and serverRef are skipped"
    );
    let u = &i.report.unreadable;
    assert_eq!(u.get(&Unreadable::OtherUser), Some(&1));
    assert_eq!(u.get(&Unreadable::RdcmanSettings), Some(&1));
    assert_eq!(u.get(&Unreadable::Certificate), Some(&1));
    assert_eq!(i.report.not_rdp, 0);
}

#[test]
fn rdcman_schema1_properties_and_clear_text() {
    let file = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<RDCMan schemaVersion="1">
  <version>2.2</version>
  <file>
    <properties>
      <name>Old</name>
      <logonCredentials inherit="None"><userName>admin</userName><domain>OLD</domain><password storeAsClearText="True">plain-pw</password></logonCredentials>
      <localResources inherit="None"><audioRedirection>0</audioRedirection><audioCaptureRedirection>1</audioCaptureRedirection><redirectClipboard>True</redirectClipboard></localResources>
    </properties>
    <group>
      <properties><name>G</name><logonCredentials inherit="FromParent" /></properties>
      <server>
        <name>s1</name>
        <displayName>Server One</displayName>
        <logonCredentials inherit="None"><userName>x\y</userName><domain>D</domain><password storeAsClearText="False">{pw}</password></logonCredentials>
        <connectionSettings inherit="None"><port>9933</port></connectionSettings>
        <remoteDesktop inherit="None"><size>1024 x 768</size><sameSizeAsClientArea>False</sameSizeAsClientArea><fullScreen>False</fullScreen></remoteDesktop>
      </server>
      <server><name>s2</name><displayName>s2</displayName><logonCredentials inherit="FromParent" /></server>
    </group>
  </file>
</RDCMan>"#,
        pw = me16("s1-pw")
    );
    let i = read(file.as_bytes(), "", &FakeDpapi).unwrap();
    let old = by_path(&i, "Old");
    assert_eq!(
        (old.user.as_str(), old.password.as_deref()),
        ("OLD\\admin", Some("plain-pw"))
    );
    let g = by_path(&i, "Old/G");
    assert_eq!(
        (g.user.as_str(), g.password.as_deref()),
        ("OLD\\admin", Some("plain-pw"))
    );
    let s1 = by_name(&i, "Server One");
    assert_eq!(
        (s1.host.as_str(), s1.port, s1.group.as_str()),
        ("s1", 9933, "Old/G")
    );
    assert_eq!(
        (s1.user.as_str(), s1.password.as_deref()),
        ("x\\y", Some("s1-pw"))
    );
    assert_eq!((s1.width, s1.height), (1024, 768));
    assert!(s1.options.sound && s1.options.microphone && s1.options.clipboard);
    assert!(by_name(&i, "s2").inherit.credentials);
    assert!(i.report.unreadable.is_empty());
}

#[test]
fn rdcman_unknown_schema_is_an_error() {
    let file = r#"<RDCMan schemaVersion="9"><file/></RDCMan>"#;
    assert!(
        read(file.as_bytes(), "", &FakeDpapi)
            .unwrap_err()
            .contains("schema version (9)")
    );
}

/// CryptProtectData for this Windows user, then the import reads it back.
#[cfg(windows)]
#[test]
#[ignore = "uses this Windows user's DPAPI keys"]
fn rdcman_dpapi_round_trip_for_this_user() {
    let utf16: Vec<u8> = "Pässwort-1"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let blob = crate::vault::dpapi::protect(&utf16).expect("CryptProtectData");
    let file = format!(
        r#"<RDCMan programVersion="2.93" schemaVersion="3"><file><properties><name>F</name></properties>
           <server><properties><name>h</name></properties>
           <logonCredentials inherit="None"><profileName scope="Local">Custom</profileName><userName>u</userName><password>{}</password><domain /></logonCredentials>
           </server></file></RDCMan>"#,
        b64(&blob)
    );
    let i = read(file.as_bytes(), "", &SystemDpapi).unwrap();
    assert_eq!(by_name(&i, "h").password.as_deref(), Some("Pässwort-1"));
}

// --- Common ------------------------------------------------------------------

#[test]
fn format_comes_from_the_content() {
    let key = crate::vault::derive(
        "pw",
        crate::vault::KdfParams {
            m_kib: 64,
            t: 1,
            p: 1,
            salt: [1; 16],
        },
    )
    .unwrap();
    let backup = crate::vault::seal(&key, br#"{"version":5,"groups":[],"connections":[{"name":"n","host":"h","port":3389,"user":"","width":0,"height":0}]}"#);
    assert_eq!(
        probe(&backup).unwrap(),
        Probe {
            format: Format::Remora,
            needs_password: true
        }
    );
    assert!(read(&backup, "", &FakeDpapi).is_err());
    assert_eq!(
        read(&backup, "pw", &FakeDpapi).unwrap().connections.len(),
        1
    );

    for junk in [
        &b"hello"[..],
        b"<html><body/></html>",
        b"\x00\x01\x02",
        b"<a/><b/>",
    ] {
        assert!(probe(junk).is_err());
    }
}

#[test]
fn summary_names_what_did_not_come_over() {
    let mut r = Report::default();
    assert_eq!(r.summary(1), "Imported 1 connection.");
    r.not_rdp = 3;
    r.ssh_passwords = 1;
    r.duplicates = 2;
    r.unreadable(Unreadable::OtherUser);
    r.no_vault = 4;
    assert_eq!(
        r.summary(12),
        "Imported 12 connections. Skipped 3 that aren't RDP or SSH and 2 already here. \
         1 password could not be read: saved by another Windows user or PC. \
         4 passwords left out: set up a master password under Security to import passwords. \
         1 SSH password left out: ssh asks for it in the terminal."
    );
    r.unreadable(Unreadable::Certificate);
    assert!(r.summary(0).contains(
        "2 passwords could not be read: 1 saved by another Windows user or PC, 1 encrypted with a certificate."
    ));
}

#[test]
fn passwords_are_dropped_and_counted_without_a_vault() {
    let file = mrng_file("mR3m", r#"ConfVersion="2.8""#, &mrng_nodes("mR3m"));
    let mut i = read(&file, "", &FakeDpapi).unwrap();
    i.drop_passwords();
    check_mrng_tree(&i, false);
    // Work and Work/Servers-Prod (a group each) and own.
    assert_eq!(i.report.no_vault, 3);
}

#[test]
fn helpers() {
    assert_eq!(user_with_domain("u", "D"), "D\\u");
    assert_eq!(user_with_domain("u@x", "D"), "u@x");
    assert_eq!(user_with_domain("", "D"), "");
    assert_eq!(split_host_port("h:3390"), ("h".into(), Some(3390)));
    assert_eq!(
        split_host_port("[fe80::1]:3390"),
        ("fe80::1".into(), Some(3390))
    );
    assert_eq!(split_host_port("fe80::1"), ("fe80::1".into(), None));
    assert_eq!(parse_size("1920 x 1080"), Some((1920, 1080)));
    assert_eq!(parse_size("FitToWindow"), None);
}

/// A MobaXterm session line: `name=` and `#icon#` with the `%` fields set
/// at their positions (MobaXterm 26), and a terminal block after them.
fn moba(name: &str, icon: u32, fields: &[(usize, &str)]) -> String {
    let n = fields.iter().map(|f| f.0).max().unwrap_or(0) + 1;
    let mut v = vec![String::new(); n.max(32)];
    for (i, val) in fields {
        v[*i] = val.to_string();
    }
    format!(
        "{name}=#{icon}#{}#MobaFont%10%0%0%-1%15#0# #-1",
        v.join("%")
    )
}

fn moba_file() -> Vec<u8> {
    let lines = [
        "[Misc]".to_string(),
        "SomeSetting=1".into(),
        "[Bookmarks]".into(),
        "SubRep=".into(),
        "ImgNum=42".into(),
        moba(
            "web1",
            109,
            &[
                (0, "0"),
                (1, "web1.lab"),
                (2, "22"),
                (3, "ops"),
                (14, r"_CurrentDrive_:\keys\id_ed25519"),
            ],
        ),
        moba(
            "behind",
            109,
            &[
                (0, "0"),
                (1, "10.1.0.9"),
                (2, "2200"),
                (3, "<default>"),
                (8, "bastion.lab"),
                (9, "2222"),
                (10, "me"),
            ],
        ),
        moba("vnc", 128, &[(0, "5"), (1, "v")]),
        "[Bookmarks_1]".into(),
        r"SubRep=Work\Servers".into(),
        "ImgNum=41".into(),
        moba(
            "dc1",
            91,
            &[
                (0, "4"),
                (1, "dc1.corp"),
                (2, "3390"),
                (3, r"CORP\admin"),
                (31, "100000100000,2,rdg.corp,,0"),
            ],
        ),
        moba(
            "app",
            91,
            &[
                (0, "4"),
                (1, "app.corp"),
                (2, "3389"),
                (3, "alex"),
                (13, "jump.corp"),
                (14, "22"),
                (15, "ops"),
            ],
        ),
        moba(
            "both",
            91,
            &[
                (0, "4"),
                (1, "b.corp"),
                (3, "alex"),
                (13, "jump.corp"),
                (31, "100000100000,2,rdg.corp"),
            ],
        ),
        moba(
            "hops",
            91,
            &[(0, "4"), (1, "h.corp"), (13, "a.corp__PIPE__b.corp")],
        ),
        moba(
            "never",
            91,
            &[
                (0, "4"),
                (1, "n.corp"),
                (20, "old-gw"),
                (31, "100000100000,0,old-gw"),
            ],
        ),
    ];
    let mut bytes = lines.join("\r\n").into_bytes();
    // A Windows-1252 name: "€ desk" (0x80 is the euro sign there).
    bytes.extend_from_slice(b"\r\n\x80 desk=#91#4%euro.corp%3389%u\r\n");
    bytes
}

#[test]
fn mobaxterm_sessions_import_rdp_and_ssh_with_folders() {
    use crate::store::Protocol;
    let file = moba_file();
    assert_eq!(
        probe(&file).unwrap(),
        Probe {
            format: Format::MobaXterm,
            needs_password: false
        }
    );
    let i = read(&file, "", &FakeDpapi).unwrap();
    let web = by_name(&i, "web1");
    assert_eq!(web.protocol, Protocol::Ssh);
    assert_eq!(
        (web.host.as_str(), web.port, web.user.as_str()),
        ("web1.lab", 22, "ops")
    );
    assert_eq!(web.ssh_key, r"C:\keys\id_ed25519");
    assert_eq!(web.group, "MobaXterm");
    let behind = by_name(&i, "behind");
    assert_eq!(
        (behind.port, behind.user.as_str()),
        (2200, ""),
        "<default> is no user"
    );
    assert_eq!(behind.jump, "me@bastion.lab:2222");

    let dc = by_name(&i, "dc1");
    assert_eq!(dc.protocol, Protocol::Rdp);
    assert_eq!(
        (dc.host.as_str(), dc.port, dc.user.as_str()),
        ("dc1.corp", 3390, r"CORP\admin")
    );
    assert_eq!(
        (dc.gateway.as_str(), dc.group.as_str()),
        ("rdg.corp", "MobaXterm/Work/Servers")
    );
    let app = by_name(&i, "app");
    assert_eq!(
        (app.jump.as_str(), app.gateway.as_str()),
        ("ops@jump.corp", "")
    );
    let both = by_name(&i, "both");
    assert_eq!(
        (both.gateway.as_str(), both.jump.as_str()),
        ("rdg.corp", "")
    );
    assert_eq!(by_name(&i, "hops").jump, "", "several hops: none");
    assert_eq!(by_name(&i, "never").gateway, "", "the gateway set to Never");
    assert_eq!(by_name(&i, "€ desk").host, "euro.corp");
    assert!(i.connections.iter().all(|c| c.password.is_none()));

    let paths: Vec<&str> = i.groups.iter().map(|g| g.path.as_str()).collect();
    assert_eq!(
        paths,
        ["MobaXterm", "MobaXterm/Work", "MobaXterm/Work/Servers"]
    );
    assert_eq!(i.report.not_rdp, 1, "vnc");
    assert_eq!(i.report.no_jump, 2, "both and hops");
    assert!(i.report.summary(8).contains(
        "2 connections came over without their SSH gateway: Remora takes one jump host, and not next to an RD Gateway."
    ));
}

#[test]
fn other_apps_files_are_found_where_they_keep_them() {
    let dir = std::env::temp_dir().join(format!("remora-found-{}", std::process::id()));
    let (appdata, docs) = (dir.join("Roaming"), dir.join("Documents"));
    std::fs::create_dir_all(docs.join("MobaXterm")).unwrap();
    std::fs::create_dir_all(appdata.join("MobaXterm")).unwrap();
    std::fs::create_dir_all(appdata.join("mRemoteNG")).unwrap();
    assert!(
        found_in(Some(&appdata), Some(&docs)).is_empty(),
        "folders alone are not files"
    );
    let in_docs = docs.join("MobaXterm").join("MobaXterm.ini");
    std::fs::write(&in_docs, b"[Bookmarks]\r\n").unwrap();
    let f = found_in(Some(&appdata), Some(&docs));
    assert_eq!(
        (f.len(), f[0].app, f[0].path.as_path()),
        (1, "MobaXterm", in_docs.as_path())
    );
    let roaming = appdata.join("MobaXterm").join("MobaXterm.ini");
    std::fs::write(&roaming, b"[Bookmarks]\r\n").unwrap();
    std::fs::write(
        appdata.join("mRemoteNG").join("confCons.xml"),
        b"<Connections/>",
    )
    .unwrap();
    let f = found_in(Some(&appdata), Some(&docs));
    assert_eq!(f[0].path, roaming, "the installed edition's file first");
    assert_eq!(
        f.iter().map(|x| x.app).collect::<Vec<_>>(),
        ["MobaXterm", "mRemoteNG"]
    );
    assert!(found_in(None, None).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn text_without_mobaxterm_sessions_is_not_taken_for_them() {
    let ini = b"[Misc]\r\nBookmarksFile=1\r\n";
    assert!(probe(ini).is_err());
}

// --- Microsoft .rdp files ----------------------------------------------------

fn encode_utf16_le(s: &str, with_bom: bool) -> Vec<u8> {
    let mut out = if with_bom {
        vec![0xFF, 0xFE]
    } else {
        Vec::new()
    };
    out.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
    out
}

#[test]
fn rdp_file_utf8_and_bom_import_as_top_level_connection() {
    let plain = b"full address:s:srv1.corp\r\nusername:s:alice\r\n";
    assert_eq!(
        probe(plain).unwrap(),
        Probe {
            format: Format::RdpFile,
            needs_password: false
        }
    );
    let imported = read(plain, "", &FakeDpapi).unwrap();
    assert!(imported.groups.is_empty());
    assert_eq!(imported.connections.len(), 1);
    let c = &imported.connections[0];
    assert_eq!(c.name, "srv1.corp");
    assert_eq!(c.host, "srv1.corp");
    assert_eq!(c.port, 3389);
    assert_eq!(c.user, "alice");
    assert_eq!(c.group, "");

    let mut with_bom = b"\xEF\xBB\xBF".to_vec();
    with_bom.extend_from_slice(plain);
    assert_eq!(probe(&with_bom).unwrap().format, Format::RdpFile);
    assert_eq!(
        read(&with_bom, "", &FakeDpapi).unwrap().connections,
        imported.connections
    );
}

#[test]
fn rdp_file_utf16le_with_and_without_bom_supports_non_ascii() {
    let text = concat!(
        "full address:s:office.corp:3390\r\n",
        "username:s:Müller\r\n",
        "domain:s:CORP\r\n",
        "remoteapplicationmode:i:1\r\n",
        "remoteapplicationprogram:s:||BüroApp\r\n",
        "remoteapplicationname:s:Büro\r\n",
    );
    for with_bom in [true, false] {
        let bytes = encode_utf16_le(text, with_bom);
        assert_eq!(
            probe(&bytes).unwrap(),
            Probe {
                format: Format::RdpFile,
                needs_password: false
            }
        );
        let parsed = rdpfile::parse(&bytes).unwrap();
        assert_eq!(parsed.connection.host, "office.corp");
        assert_eq!(parsed.connection.port, 3390);
        assert_eq!(parsed.connection.user, r"CORP\Müller");
        assert_eq!(parsed.connection.opens, crate::store::Opens::Apps);
        assert_eq!(parsed.connection.apps[0].name, "Büro");
    }
}

#[test]
fn rdp_file_ipv6_alternate_address_and_server_port() {
    let v6_port = rdpfile::parse(b"full address:s:[::1]:3390\n").unwrap();
    assert_eq!(
        (v6_port.connection.host.as_str(), v6_port.connection.port),
        ("::1", 3390)
    );

    let v6_bracket = rdpfile::parse(b"full address:s:[fe80::1]\n").unwrap();
    assert_eq!(
        (
            v6_bracket.connection.host.as_str(),
            v6_bracket.connection.port
        ),
        ("fe80::1", 3389)
    );

    let v6_bare = rdpfile::parse(b"full address:s:2001:db8::1\n").unwrap();
    assert_eq!(
        (v6_bare.connection.host.as_str(), v6_bare.connection.port),
        ("2001:db8::1", 3389)
    );

    let alt_fallback =
        rdpfile::parse(b"full address:s:   \nalternate full address:s:backup.corp:3395\n").unwrap();
    assert_eq!(
        (
            alt_fallback.connection.host.as_str(),
            alt_fallback.connection.port
        ),
        ("backup.corp", 3395)
    );

    let alt_only = rdpfile::parse(b"alternate full address:s:alt.corp\n").unwrap();
    assert_eq!(
        (alt_only.connection.host.as_str(), alt_only.connection.port),
        ("alt.corp", 3389)
    );

    let port_override = rdpfile::parse(b"full address:s:[::1]:3390\nserver port:i:4444\n").unwrap();
    assert_eq!(
        (
            port_override.connection.host.as_str(),
            port_override.connection.port
        ),
        ("::1", 4444)
    );

    let zero_port = rdpfile::parse(b"full address:s:h:0\nserver port:i:0\n").unwrap();
    assert_eq!(zero_port.connection.port, 3389);
}

#[test]
fn rdp_file_domain_and_username_combining() {
    let joined = rdpfile::parse(b"full address:s:h\nusername:s:admin\ndomain:s:CORP\n").unwrap();
    assert_eq!(joined.connection.user, r"CORP\admin");

    let upn = rdpfile::parse(b"full address:s:h\nusername:s:alice@corp\ndomain:s:CORP\n").unwrap();
    assert_eq!(upn.connection.user, "alice@corp");

    let prefixed =
        rdpfile::parse(b"full address:s:h\nusername:s:DOM\\bob\ndomain:s:CORP\n").unwrap();
    assert_eq!(prefixed.connection.user, r"DOM\bob");
}

#[test]
fn rdp_file_gateway_usage_methods() {
    for method in ["1", "2"] {
        let s =
            format!("full address:s:h\ngatewayhostname:s:gw.corp\ngatewayusagemethod:i:{method}\n");
        let parsed = rdpfile::parse(s.as_bytes()).unwrap();
        assert_eq!(parsed.connection.gateway, "gw.corp");
    }
    for method in ["0", "4"] {
        let s =
            format!("full address:s:h\ngatewayhostname:s:gw.corp\ngatewayusagemethod:i:{method}\n");
        let parsed = rdpfile::parse(s.as_bytes()).unwrap();
        assert_eq!(parsed.connection.gateway, "");
    }
    let omitted = rdpfile::parse(b"full address:s:h\ngatewayhostname:s:gw.corp:443\n").unwrap();
    assert_eq!(omitted.connection.gateway, "gw.corp:443");
}

#[test]
fn rdp_file_display_sizing_and_color_depth() {
    let windowed = rdpfile::parse(
        b"full address:s:h\nscreen mode id:i:1\ndesktopwidth:i:1600\ndesktopheight:i:900\nsmart sizing:i:1\nsession bpp:i:24\n",
    )
    .unwrap();
    assert!(!windowed.fullscreen);
    assert!(windowed.smart_sizing);
    assert_eq!(
        windowed.connection.options.display_mode,
        crate::store::DisplayMode::SmartSize
    );
    assert_eq!(
        (windowed.connection.width, windowed.connection.height),
        (1600, 900)
    );
    assert_eq!(windowed.connection.options.quality.color_depth, 24);

    let fullscreen = rdpfile::parse(
        b"full address:s:h\nscreen mode id:i:2\ndesktopwidth:i:1920\ndesktopheight:i:1080\nsmart sizing:i:0\n",
    )
    .unwrap();
    assert!(fullscreen.fullscreen);
    assert!(!fullscreen.smart_sizing);
    assert_eq!(
        fullscreen.connection.options.display_mode,
        crate::store::DisplayMode::Resize
    );
    assert_eq!(
        (fullscreen.connection.width, fullscreen.connection.height),
        (0, 0)
    );

    for bpp in [15u16, 16, 24, 32] {
        let parsed =
            rdpfile::parse(format!("full address:s:h\nsession bpp:i:{bpp}\n").as_bytes()).unwrap();
        assert_eq!(parsed.connection.options.quality.color_depth, bpp);
    }
    let invalid_bpp = rdpfile::parse(b"full address:s:h\nsession bpp:i:8\n").unwrap();
    assert_eq!(invalid_bpp.connection.options.quality.color_depth, 32);
}

#[test]
fn rdp_file_sharing_audio_and_safe_drive_port_handling() {
    let parsed = rdpfile::parse(
        b"full address:s:h\n\
          redirectclipboard:i:1\n\
          redirectprinters:i:1\n\
          redirectsmartcards:i:1\n\
          redirectcomports:i:1\n\
          redirectdrives:i:1\n\
          drivestoredirect:s:*\n\
          audiomode:i:0\n\
          audiocapturemode:i:1\n",
    )
    .unwrap();
    let o = &parsed.connection.options;
    assert!(o.clipboard && o.printers && o.smart_cards && o.sound && o.microphone);
    assert!(
        o.ports.is_empty(),
        "COM ports stay unshared until enabled in Remora"
    );
    assert!(
        o.drives.is_empty(),
        "drives stay unshared until enabled in Remora"
    );
    assert!(parsed.redirect_com_ports);
    assert!(parsed.redirect_drives);
    assert_eq!(parsed.drives_to_redirect.as_deref(), Some("*"));

    for mode in [1, 2] {
        let s = format!("full address:s:h\naudiomode:i:{mode}\n");
        let p = rdpfile::parse(s.as_bytes()).unwrap();
        assert!(!p.connection.options.sound);
    }
}

#[test]
fn rdp_file_remoteapp_and_metadata_fields() {
    let app = rdpfile::parse_with_name(
        b"full address:s:app.corp\n\
          remoteapplicationmode:i:1\n\
          remoteapplicationprogram:s:||Excel\n\
          remoteapplicationname:s:Microsoft Excel\n\
          remoteapplicationcmdline:s:/r book.xlsx\n\
          shell working directory:s:C:\\Docs\n\
          administrative session:i:1\n\
          alternate shell:s:cmd.exe\n\
          authentication level:i:2\n\
          enablecredsspsupport:i:0\n\
          password 51:b:01000000AABBCCDD\n\
          unknown setting:s:ignored value\n",
        Some("Finance App"),
    )
    .unwrap();
    assert_eq!(app.connection.name, "Finance App");
    assert_eq!(app.connection.opens, crate::store::Opens::Apps);
    assert_eq!(app.connection.apps.len(), 1);
    assert_eq!(app.connection.apps[0].name, "Microsoft Excel");
    assert_eq!(app.connection.apps[0].program, "||Excel");
    assert_eq!(app.connection.apps[0].args, "/r book.xlsx");
    assert_eq!(app.connection.apps[0].working_dir, r"C:\Docs");
    assert!(app.admin);
    assert!(app.connection.admin_console);
    assert_eq!(app.alternate_shell.as_deref(), Some("cmd.exe"));
    assert_eq!(app.connection.alternate_shell, "cmd.exe");
    assert_eq!(app.working_dir.as_deref(), Some(r"C:\Docs"));
    assert_eq!(app.connection.working_dir, "");
    assert_eq!(app.authentication_level, Some(2));
    assert_eq!(app.enable_credssp, Some(false));
    assert!(!app.connection.legacy_security);

    let admin_desktop = rdpfile::parse(
        b"full address:s:srv.corp\n\
          smart sizing:i:1\n\
          administrative session:i:1\n\
          alternate shell:s:powershell.exe\n\
          shell working directory:s:C:\\Admin\n",
    )
    .unwrap();
    assert_eq!(
        admin_desktop.connection.options.display_mode,
        crate::store::DisplayMode::SmartSize
    );
    assert!(admin_desktop.connection.admin_console);
    assert_eq!(admin_desktop.connection.alternate_shell, "powershell.exe");
    assert_eq!(admin_desktop.connection.working_dir, r"C:\Admin");

    let fallback_name = rdpfile::parse(
        b"full address:s:app.corp\n\
          remoteapplicationmode:i:1\n\
          remoteapplicationprogram:s:||notepad\n",
    )
    .unwrap();
    assert_eq!(fallback_name.connection.apps[0].name, "Notepad");

    let desktop = rdpfile::parse(
        b"full address:s:app.corp\n\
          remoteapplicationmode:i:0\n\
          remoteapplicationprogram:s:||Excel\n",
    )
    .unwrap();
    assert_eq!(desktop.connection.opens, crate::store::Opens::Desktop);
    assert!(desktop.connection.apps.is_empty());
}

#[test]
fn rdp_file_round_trip_and_export_safety() {
    use crate::store::{AppEntry, Connection, DisplayMode, Opens, Quality, SessionOptions};

    let options = SessionOptions {
        display_mode: DisplayMode::SmartSize,
        quality: Quality {
            color_depth: 24,
            ..Quality::default()
        },
        clipboard: true,
        sound: true,
        printers: true,
        smart_cards: true,
        microphone: true,
        ..SessionOptions::default()
    };

    let desktop = Connection {
        name: "rdp.corp".into(),
        host: "rdp.corp".into(),
        port: 3390,
        user: r"CORP\alice".into(),
        width: 1440,
        height: 900,
        options,
        password: Some("s3cret-pw".into()),
        gateway: "gw.corp".into(),
        gateway_user: r"GW\alice".into(),
        gateway_password: Some("gw-s3cret-pw".into()),
        admin_console: true,
        alternate_shell: r"C:\Tools\shell.exe".into(),
        working_dir: r"C:\Tools".into(),
        ..Connection::default()
    };
    let exported = rdpfile::export_rdp(&desktop);
    assert!(
        !exported.contains("s3cret-pw") && !exported.contains("gw-s3cret-pw"),
        "passwords are never written to .rdp exports"
    );
    assert!(
        exported.lines().any(|l| l == "smart sizing:i:1"),
        "{exported}"
    );
    assert!(
        exported.lines().any(|l| l == "administrative session:i:1"),
        "{exported}"
    );
    assert!(
        exported
            .lines()
            .any(|l| l == r"alternate shell:s:C:\Tools\shell.exe"),
        "{exported}"
    );
    assert!(
        exported
            .lines()
            .any(|l| l == r"shell working directory:s:C:\Tools"),
        "{exported}"
    );
    let parsed = rdpfile::parse(exported.as_bytes()).unwrap();
    let mut expected = desktop.clone();
    expected.password = None;
    expected.gateway_user.clear();
    expected.gateway_password = None;
    assert_eq!(parsed.connection, expected);
    assert!(!parsed.fullscreen);

    let ipv6_fit = Connection {
        name: "v6".into(),
        host: "::1".into(),
        port: 3389,
        ..Connection::default()
    };
    let exported_v6 = rdpfile::export_rdp(&ipv6_fit);
    let parsed_v6 = rdpfile::parse_with_name(exported_v6.as_bytes(), Some("v6")).unwrap();
    assert_eq!(parsed_v6.connection, ipv6_fit);
    assert!(parsed_v6.fullscreen);

    let remote_app = Connection {
        name: "Work Apps".into(),
        host: "apps.corp".into(),
        port: 3389,
        opens: Opens::Apps,
        apps: vec![AppEntry {
            name: "Calc".into(),
            program: "||calc".into(),
            args: "/sci".into(),
            working_dir: r"C:\Work".into(),
        }],
        ..Connection::default()
    };
    let exported_app = rdpfile::export_rdp(&remote_app);
    let parsed_app = rdpfile::parse_with_name(exported_app.as_bytes(), Some("Work Apps")).unwrap();
    assert_eq!(parsed_app.connection, remote_app);

    let injected = Connection {
        name: "bad".into(),
        host: "srv.corp\r\nredirectdrives:i:1".into(),
        user: "u\nredirectclipboard:i:1".into(),
        gateway: "gw\r\ngatewayusagemethod:i:0".into(),
        alternate_shell: "cmd.exe\r\nredirectdrives:i:1\0".into(),
        working_dir: "C:\\Work\nredirectclipboard:i:1".into(),
        ..Connection::default()
    };
    let exported_safe = rdpfile::export_rdp(&injected);
    assert!(!exported_safe.lines().any(|l| l == "redirectdrives:i:1"));
    assert!(!exported_safe.lines().any(|l| l == "redirectclipboard:i:1"));
    let parsed_safe = rdpfile::parse(exported_safe.as_bytes()).unwrap();
    assert!(!parsed_safe.redirect_drives);
    assert!(!parsed_safe.connection.options.clipboard);
}

#[test]
fn drop_passwords_strips_and_counts_gateway_passwords() {
    let mut imported = Imported {
        groups: vec![Group {
            path: "Corp".into(),
            password: Some("g-pw".into()),
            gateway_password: Some("g-gw-pw".into()),
            ..Group::default()
        }],
        connections: vec![Connection {
            name: "db".into(),
            password: Some("c-pw".into()),
            gateway_password: Some("c-gw-pw".into()),
            ..Connection::default()
        }],
        report: Report::default(),
    };
    imported.drop_passwords();
    assert_eq!(imported.report.no_vault, 4);
    assert_eq!(imported.groups[0].password, None);
    assert_eq!(imported.groups[0].gateway_password, None);
    assert_eq!(imported.connections[0].password, None);
    assert_eq!(imported.connections[0].gateway_password, None);
}

#[test]
fn rdp_file_rejects_malformed_binary_and_non_rdp_inputs() {
    let bad_bytes: [&[u8]; 7] = [
        b"",
        b"\x00\x01\x02",
        b"\xFF\xFE\x00",
        b"\xFF\xFE\x00\xD8",
        b"\xC3\x28",
        b"\x00\x00\x00\x00",
        b"full address:s:h\x07\n",
    ];
    for raw in bad_bytes {
        assert!(
            rdpfile::parse(raw).is_err(),
            "expected binary/invalid error"
        );
        assert!(probe(raw).is_err(), "expected probe failure");
    }

    let oversized = vec![b'a'; (1 << 20) + 1];
    assert!(rdpfile::parse(&oversized).is_err());

    for invalid_text in [
        &b"desktopwidth:i:1920\n"[..],
        b"full address:x:host\n",
        b"full address:s:host\ngarbage\n",
    ] {
        assert!(rdpfile::parse(invalid_text).is_err());
        assert!(probe(invalid_text).is_err());
    }
    assert!(rdpfile::parse(b"full address:s:\n").is_err());
    assert!(read(b"full address:s:\n", "", &FakeDpapi).is_err());

    for other in [
        &br#"{"version":5,"connections":[]}"#[..],
        b"[Misc]\r\nfoo=bar\r\n",
        b"<Connections/>",
        b"<RDCMan/>",
        b"Here is a note mentioning full address:s:host in prose.\n",
    ] {
        assert_ne!(
            probe(other).ok().map(|p| p.format),
            Some(Format::RdpFile),
            "must not misidentify other formats as .rdp"
        );
    }
}
