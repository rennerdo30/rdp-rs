//! A from-scratch RDP client protocol stack.
//!
//! Layering (bottom to top), each in its own module:
//! - [`transport`]: TCP, TLS upgrade (rustls) and PDU framing (TPKT / fast-path / DER)
//! - [`gateway`]: RD Gateway tunnel (MS-TSGU HTTP transport over a WebSocket)
//! - [`x224`]: TPKT + X.224 connection request/confirm with RDP negotiation (MS-RDPBCGR 2.2.1.1/2)
//! - [`credssp`] + [`ntlm`]: network level authentication (MS-CSSP, MS-NLMP NTLMv2)
//! - [`mcs`] + [`gcc`]: T.125 MCS domain and T.124 GCC conference data (MS-RDPBCGR 2.2.1.3-2.2.1.9)
//! - [`pdu`]: share control/data PDUs, client info, capabilities, finalization
//! - [`fastpath`] + [`input`]: fast-path output updates and fast-path input events
//! - [`compress`]: bulk decompression, RDP 4.0 to 6.1 (MS-RDPBCGR 3.1.8, MS-RDPEGDI 3.1.8)
//! - [`codec`]: interleaved RLE and planar bitmap codecs (MS-RDPBCGR 2.2.9.1.1.3.1.2.4, MS-RDPEGDI 2.2.2.5.1)
//! - [`dvc`] + [`disp`]: dynamic virtual channels (MS-RDPEDYC) and Display Control (MS-RDPEDISP)
//! - [`monitor`]: multi-monitor layouts (MS-RDPBCGR 2.2.1.3.6, 2.2.1.3.10, 2.2.12.1)
//! - [`gfx`]: the graphics pipeline (MS-RDPEGFX), opt-in through [`Graphics::Gfx`]
//! - [`surfcmd`]: surface commands with RemoteFX and NSCodec (MS-RDPBCGR 2.2.9.2, MS-RDPRFX)
//! - [`license`]: the licensing exchange (MS-RDPELE)
//! - [`cliprdr`]: clipboard redirection on the `cliprdr` channel (MS-RDPECLIP)
//! - [`client`]: the connection sequence and the session loop
//! - [`autodetect`]: network auto-detection, RTT and bandwidth (MS-RDPBCGR 2.2.14)
//! - [`redirect`]: server redirection (session broker, load balancing) and RDSTLS
//! - [`rdpsnd`]: audio output on the `rdpsnd` channel (MS-RDPEA)
//! - [`audin`]: microphone redirection on the `AUDIO_INPUT` dynamic channel (MS-RDPEAI)
//! - [`camera`]: camera redirection on the `RDCamera_*` dynamic channels (MS-RDPECAM)
//! - [`rail`]: RemoteApp, the `rail` channel and window orders (MS-RDPERP)
//! - [`rdpei`]: touch and pen input on the `Microsoft::Windows::RDS::Input` dynamic channel (MS-RDPEI)
//! - [`server`]: the server side for Remora Host: TLS, the connection sequence,
//!   bitmap updates and input (MS-RDPBCGR)
//! - [`server_ext`]: server-side protocol building blocks (Planar fast-path bitmaps,
//!   pointer shapes, Display Control, clipboard redirection)
//! - [`video`]: video redirection, Video Optimized Remoting (MS-RDPEVOR) with geometry tracking (MS-RDPEGT)
//! - [`rdpdr`]: device redirection (MS-RDPEFS) with shared drives, printers (MS-RDPEPC), smart cards (MS-RDPESC) and serial/parallel ports (MS-RDPESP)
//! - [`assistance`] + [`encomsp`] + [`preconnection`]: joining a shared desktop
//!   (Desktop Sharing, shadowing) from an invitation (MS-RAI, MS-RA, MS-RDPEMC, MS-RDPEPS)

pub mod assistance;
pub mod audin;
pub mod autodetect;
pub mod camera;
pub mod channel;
pub mod client;
pub mod cliprdr;
pub mod codec;
pub mod compress;
pub mod credssp;
pub mod crypto;
pub mod cursor;
pub mod der;
pub(crate) mod des;
pub mod disp;
pub mod dvc;
pub mod encomsp;
pub mod error;
pub mod experience;
pub mod fastpath;
pub mod framebuffer;
pub mod gateway;
pub mod gcc;
pub mod gfx;
pub mod input;
pub mod license;
pub mod log;
pub mod mcs;
pub mod monitor;
pub mod multitransport;
pub mod ntlm;
pub mod orders;
pub mod pdu;
pub mod pointer;
pub mod preconnection;
pub mod progress;
pub mod rail;
pub mod rdpdr;
pub mod rdpei;
pub mod rdpeudp;
pub mod rdpsnd;
pub mod redirect;
pub mod security;
pub mod server;
pub mod server_ext;
pub mod surfcmd;
pub mod transport;
pub mod video;
pub mod x224;

pub use assistance::{AssistanceLogon, Invitation};
pub use audin::{AudioInput, AudioInputHandle, CaptureBackend, audin};
pub use autodetect::NetworkCharacteristics;
pub use camera::{CameraBackend, CameraHandle, cameras};
pub use channel::{ChannelOut, StaticChannel};
pub use client::{
    CertificateCheck, Client, ClientStats, CloseReason, Config, ConnectionInfo, Connector,
    ConnectorStream, PollOutcome, ServerCertificate,
};
pub use cliprdr::{ClipboardBackend, ClipboardHandle, Cliprdr, cliprdr};
pub use compress::Compression;
pub use credssp::{AuthFactory, AuthPackage, AuthParams, Step};
pub use disp::{DisplayControl, DisplayHandle, display_control};
pub use dvc::{Drdynvc, DvcOut, DynamicChannel, LocalClose, StaticOverDvc};
pub use encomsp::{Control, MultipartyEvent, MultipartyHandle, MultipartyState, multiparty};
pub use error::{Error, Result};
pub use experience::{ConnectionType, Experience};
pub use framebuffer::{Damage, Framebuffer};
pub use gateway::GatewayConfig;
pub use gfx::h264::{H264Decoder, H264Factory, Yuv420Frame};
pub use gfx::{GfxStats, Graphics};
pub use input::{InputEvent, KeyboardInfo};
pub use log::set_verbose;
pub use monitor::{Monitor, Orientation, VirtualDesktop};
pub use pdu::AutoReconnectCookie;
pub use pointer::{PointerShape, PointerUpdate};
pub use progress::{ConnectProgress, ConnectStep};
pub use rail::{RailEvent, RailHandle, RailState, RailWindow, RemoteApp};
pub use rdpdr::{
    Device, Drive, IoCompletion, IoRequest, PrintBackend, PrintFormat, Printer, PrinterInfo, Rdpdr,
    RdpdrHandle, SmartCardBackend, rdpdr, share_printers, smart_card_device,
};
pub use rdpdr::{PortInfo, PortKind, SerialBackend, SerialPort, port_device};
pub use rdpei::{
    PenContact, PenFrame, TouchContact, TouchFrame, TouchHandle, TouchInput, TouchOptions,
    touch_input,
};
pub use rdpsnd::{
    AudioBackend, AudioCodecs, AudioDecoder, AudioHandle, PcmFormat, Rdpsnd, rdpsnd, rdpsnd_with,
};
pub use redirect::Redirection;
pub use transport::Waker;
