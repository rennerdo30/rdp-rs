//! Server-side Display Control virtual channel PDU codec (MS-RDPEDISP
//! 2.2.1.1, 2.2.2.1, 2.2.2.2, 2.2.2.2.1).

use crate::cursor::{Put, Reader};
use crate::disp::clamp_size;
pub use crate::disp::{
    CHANNEL_NAME, DisplayCaps, MAX_SIZE, MIN_SIZE, MONITOR_LAYOUT_SIZE, MONITOR_PRIMARY,
    PDU_TYPE_CAPS, PDU_TYPE_MONITOR_LAYOUT,
};
use crate::error::{Result, proto};

/// Maximum monitors allowed in a Display Control layout (MS-RDPEDISP 2.2.2.2).
pub const MAX_NUM_MONITORS: u32 = 16;

/// `ORIENTATION_LANDSCAPE` (MS-RDPEDISP 2.2.2.2.1).
pub const ORIENTATION_LANDSCAPE: u32 = 0;
/// `ORIENTATION_PORTRAIT` (MS-RDPEDISP 2.2.2.2.1).
pub const ORIENTATION_PORTRAIT: u32 = 90;
/// `ORIENTATION_LANDSCAPE_FLIPPED` (MS-RDPEDISP 2.2.2.2.1).
pub const ORIENTATION_LANDSCAPE_FLIPPED: u32 = 180;
/// `ORIENTATION_PORTRAIT_FLIPPED` (MS-RDPEDISP 2.2.2.2.1).
pub const ORIENTATION_PORTRAIT_FLIPPED: u32 = 270;

/// One decoded `DISPLAYCONTROL_MONITOR_LAYOUT` entry (MS-RDPEDISP 2.2.2.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorEntry {
    pub primary: bool,
    pub flags: u32,
    pub left: i32,
    pub top: i32,
    pub width: u32,
    pub height: u32,
    pub physical_width_mm: u32,
    pub physical_height_mm: u32,
    pub orientation: u32,
    pub desktop_scale_factor: u32,
    pub device_scale_factor: u32,
}

impl MonitorEntry {
    /// Returns `desktop_scale_factor` if in the valid MS-RDPEDISP range
    /// `100..=500`, or `100` otherwise.
    pub fn effective_desktop_scale(&self) -> u32 {
        if (100..=500).contains(&self.desktop_scale_factor) {
            self.desktop_scale_factor
        } else {
            100
        }
    }
}

/// Decoded `DISPLAYCONTROL_MONITOR_LAYOUT_PDU` (MS-RDPEDISP 2.2.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorLayout {
    pub monitors: Vec<MonitorEntry>,
}

impl MonitorLayout {
    /// Returns the primary monitor entry.
    ///
    /// Layouts returned by [`decode_monitor_layout`] are guaranteed to contain
    /// exactly one primary monitor at `(0, 0)`.
    pub fn primary(&self) -> &MonitorEntry {
        self.monitors
            .iter()
            .find(|m| m.primary)
            .unwrap_or_else(|| self.monitors.first().expect("MonitorLayout is non-empty"))
    }

    /// Computes the bounding desktop `(width, height)` across all monitors,
    /// validating that each side stays within `MIN_SIZE..=MAX_SIZE`.
    pub fn desktop_size(&self) -> Result<(u16, u16)> {
        if self.monitors.is_empty() {
            return proto("display control monitor layout has no monitors");
        }
        let mut min_left = i64::MAX;
        let mut min_top = i64::MAX;
        let mut max_right = i64::MIN;
        let mut max_bottom = i64::MIN;
        for m in &self.monitors {
            let l = i64::from(m.left);
            let t = i64::from(m.top);
            let r = l + i64::from(m.width);
            let b = t + i64::from(m.height);
            min_left = min_left.min(l);
            min_top = min_top.min(t);
            max_right = max_right.max(r);
            max_bottom = max_bottom.max(b);
        }
        let total_w = max_right - min_left;
        let total_h = max_bottom - min_top;
        let range = i64::from(MIN_SIZE)..=i64::from(MAX_SIZE);
        if !range.contains(&total_w) || !range.contains(&total_h) {
            return proto(format!(
                "display control desktop bounding box {total_w}x{total_h} outside {MIN_SIZE}..={MAX_SIZE}"
            ));
        }
        Ok((total_w as u16, total_h as u16))
    }
}

/// Default server capabilities (`DISPLAYCONTROL_CAPS_PDU`, MS-RDPEDISP 2.2.2.1).
pub fn default_server_caps(max_num_monitors: u32) -> DisplayCaps {
    DisplayCaps {
        max_num_monitors: max_num_monitors.clamp(1, MAX_NUM_MONITORS),
        max_monitor_area_factor_a: MAX_SIZE,
        max_monitor_area_factor_b: MAX_SIZE,
    }
}

/// Encodes `DISPLAYCONTROL_CAPS_PDU` (MS-RDPEDISP 2.2.1.1 + 2.2.2.1).
pub fn encode_caps(caps: &DisplayCaps) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.put_u32(PDU_TYPE_CAPS);
    out.put_u32(20); // Length
    out.put_u32(caps.max_num_monitors);
    out.put_u32(caps.max_monitor_area_factor_a);
    out.put_u32(caps.max_monitor_area_factor_b);
    out
}

/// Validates a single desktop/monitor size per MS-RDPEDISP 2.2.2.2.1:
/// `200..=8192` on both sides and an even width.
pub fn validate_desktop_size(width: u32, height: u32) -> Result<(u16, u16)> {
    if !(MIN_SIZE..=MAX_SIZE).contains(&width) {
        return proto(format!(
            "display control width {width} outside {MIN_SIZE}..={MAX_SIZE}"
        ));
    }
    if !width.is_multiple_of(2) {
        return proto(format!("display control width {width} must be even"));
    }
    if !(MIN_SIZE..=MAX_SIZE).contains(&height) {
        return proto(format!(
            "display control height {height} outside {MIN_SIZE}..={MAX_SIZE}"
        ));
    }
    Ok((width as u16, height as u16))
}

/// Clamps `(width, height)` to `200..=8192`, forces an even width, and
/// optionally respects the area cap of `caps` (MS-RDPEDISP 2.2.2.1, 2.2.2.2.1).
pub fn clamp_desktop_size(width: u32, height: u32, caps: Option<&DisplayCaps>) -> (u16, u16) {
    let (w, h) = clamp_size(width, height, caps);
    (w as u16, h as u16)
}

/// Decodes and validates a client `DISPLAYCONTROL_MONITOR_LAYOUT_PDU`
/// (MS-RDPEDISP 2.2.1.1, 2.2.2.2, 2.2.2.2.1).
pub fn decode_monitor_layout(msg: &[u8]) -> Result<MonitorLayout> {
    let mut r = Reader::new(msg);
    let ty = r.u32()?;
    let len = r.u32()? as usize;
    if ty != PDU_TYPE_MONITOR_LAYOUT {
        return proto(format!(
            "display control: expected monitor layout type {PDU_TYPE_MONITOR_LAYOUT}, got {ty}"
        ));
    }
    if len < 16 || len > msg.len() {
        return proto(format!(
            "display control monitor layout length {len} invalid for {} byte message",
            msg.len()
        ));
    }

    let mut b = Reader::new(&msg[8..len]);
    let entry_size = b.u32()?;
    if entry_size != MONITOR_LAYOUT_SIZE {
        return proto(format!(
            "display control MonitorLayoutSize {entry_size}, expected {MONITOR_LAYOUT_SIZE}"
        ));
    }
    let num_monitors = b.u32()?;
    if !(1..=MAX_NUM_MONITORS).contains(&num_monitors) {
        return proto(format!(
            "display control NumMonitors {num_monitors} outside 1..={MAX_NUM_MONITORS}"
        ));
    }
    let expected_body = (num_monitors as usize)
        .checked_mul(MONITOR_LAYOUT_SIZE as usize)
        .and_then(|n| n.checked_add(8))
        .ok_or_else(|| crate::Error::Protocol("display control layout size overflow".into()))?;
    if len - 8 != expected_body {
        return proto(format!(
            "display control layout body length {} does not match NumMonitors={num_monitors} (expected {expected_body})",
            len - 8
        ));
    }

    let mut monitors = Vec::with_capacity(num_monitors as usize);
    let mut primary_count = 0usize;
    for _ in 0..num_monitors {
        // DISPLAYCONTROL_MONITOR_LAYOUT (MS-RDPEDISP 2.2.2.2.1).
        let flags = b.u32()?;
        let left = b.u32()? as i32;
        let top = b.u32()? as i32;
        let width = b.u32()?;
        let height = b.u32()?;
        let physical_width_mm = b.u32()?;
        let physical_height_mm = b.u32()?;
        let orientation = b.u32()?;
        let desktop_scale_factor = b.u32()?;
        let device_scale_factor = b.u32()?;

        validate_desktop_size(width, height)?;
        if !matches!(
            orientation,
            ORIENTATION_LANDSCAPE
                | ORIENTATION_PORTRAIT
                | ORIENTATION_LANDSCAPE_FLIPPED
                | ORIENTATION_PORTRAIT_FLIPPED
        ) {
            return proto(format!("display control invalid orientation {orientation}"));
        }
        let right = i64::from(left) + i64::from(width) - 1;
        let bottom = i64::from(top) + i64::from(height) - 1;
        if i32::try_from(right).is_err() || i32::try_from(bottom).is_err() {
            return proto("display control monitor coordinates overflow i32");
        }

        let primary = flags & MONITOR_PRIMARY != 0;
        if primary {
            if left != 0 || top != 0 {
                return proto(format!(
                    "display control primary monitor must be at (0, 0), got ({left}, {top})"
                ));
            }
            primary_count += 1;
        }

        monitors.push(MonitorEntry {
            primary,
            flags,
            left,
            top,
            width,
            height,
            physical_width_mm,
            physical_height_mm,
            orientation,
            desktop_scale_factor,
            device_scale_factor,
        });
    }

    if primary_count != 1 {
        return proto(format!(
            "display control layout must contain exactly 1 primary monitor, got {primary_count}"
        ));
    }

    Ok(MonitorLayout { monitors })
}

/// Decodes a `DISPLAYCONTROL_MONITOR_LAYOUT_PDU` and validates it against
/// the server's advertised `DisplayCaps` (MS-RDPEDISP 2.2.2.1, 2.2.2.2).
pub fn decode_monitor_layout_for_caps(msg: &[u8], caps: &DisplayCaps) -> Result<MonitorLayout> {
    let layout = decode_monitor_layout(msg)?;
    let max_monitors = caps.max_num_monitors.max(1);
    if layout.monitors.len() as u32 > max_monitors {
        return proto(format!(
            "display control layout has {} monitors, exceeding cap {max_monitors}",
            layout.monitors.len()
        ));
    }
    let a = u128::from(caps.max_monitor_area_factor_a);
    let b = u128::from(caps.max_monitor_area_factor_b);
    if a > 0 && b > 0 {
        let limit = a * b * u128::from(max_monitors);
        let area: u128 = layout
            .monitors
            .iter()
            .map(|m| u128::from(m.width) * u128::from(m.height))
            .sum();
        if area > limit {
            return proto(format!(
                "display control total area {area} exceeds cap {limit}"
            ));
        }
    }
    Ok(layout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disp::{monitor_layout_pdu, monitors_layout_pdu, parse_caps};
    use crate::monitor::{Monitor, Orientation, VirtualDesktop};

    #[test]
    fn caps_roundtrip_with_client_parser() {
        let caps = default_server_caps(16);
        let pdu = encode_caps(&caps);
        assert_eq!(
            pdu,
            [
                0x05, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x20,
                0x00, 0x00, 0x00, 0x20, 0x00, 0x00,
            ]
        );
        assert_eq!(parse_caps(&pdu).unwrap(), caps);
    }

    #[test]
    fn single_and_multi_monitor_layout_roundtrip() {
        let pdu1 = monitor_layout_pdu(1920, 1080, 150);
        let layout1 = decode_monitor_layout(&pdu1).unwrap();
        assert_eq!(layout1.monitors.len(), 1);
        assert!(layout1.primary().primary);
        assert_eq!(
            (layout1.primary().width, layout1.primary().height),
            (1920, 1080)
        );
        assert_eq!(layout1.primary().desktop_scale_factor, 150);
        assert_eq!(layout1.primary().device_scale_factor, 140);
        assert_eq!(layout1.primary().effective_desktop_scale(), 150);
        assert_eq!(layout1.desktop_size().unwrap(), (1920, 1080));

        let mut m1 = Monitor::new(0, 0, 1920, 1080, true);
        m1.physical_mm = (527, 296);
        m1.scale = 125;
        let mut m2 = Monitor::new(1920, 0, 1280, 1024, false);
        m2.orientation = Orientation::Portrait;
        m2.scale = 100;
        let desktop = VirtualDesktop::new(&[m1, m2]).unwrap();
        let pdu2 = monitors_layout_pdu(&desktop, 100);

        let caps = DisplayCaps {
            max_num_monitors: 4,
            max_monitor_area_factor_a: 2560,
            max_monitor_area_factor_b: 1440,
        };
        let layout2 = decode_monitor_layout_for_caps(&pdu2, &caps).unwrap();
        assert_eq!(layout2.monitors.len(), 2);
        assert_eq!(layout2.monitors[0].physical_width_mm, 527);
        assert_eq!(layout2.monitors[0].physical_height_mm, 296);
        assert_eq!(layout2.monitors[1].left, 1920);
        assert_eq!(layout2.monitors[1].orientation, ORIENTATION_PORTRAIT);
        assert_eq!(layout2.desktop_size().unwrap(), (3200, 1080));
    }

    #[test]
    fn validation_and_clamping_bounds() {
        assert_eq!(validate_desktop_size(200, 200).unwrap(), (200, 200));
        assert_eq!(validate_desktop_size(8192, 8192).unwrap(), (8192, 8192));
        assert!(validate_desktop_size(199, 200).is_err());
        assert!(validate_desktop_size(200, 199).is_err());
        assert!(validate_desktop_size(201, 200).is_err());
        assert!(validate_desktop_size(1921, 1080).is_err());
        assert!(validate_desktop_size(8194, 1080).is_err());
        assert!(validate_desktop_size(1920, 8193).is_err());

        assert_eq!(clamp_desktop_size(100, 50, None), (200, 200));
        assert_eq!(clamp_desktop_size(1921, 1080, None), (1920, 1080));
        assert_eq!(clamp_desktop_size(9000, 9000, None), (8192, 8192));
        let caps = DisplayCaps {
            max_num_monitors: 1,
            max_monitor_area_factor_a: 1920,
            max_monitor_area_factor_b: 1080,
        };
        assert_eq!(clamp_desktop_size(3840, 2160, Some(&caps)), (1920, 1080));
    }

    #[test]
    fn malformed_truncated_and_out_of_bounds_rejected() {
        let valid = monitor_layout_pdu(1280, 720, 100);
        // Every prefix truncation returns Err without panic.
        for n in 0..valid.len() {
            assert!(decode_monitor_layout(&valid[..n]).is_err(), "len {n}");
        }

        // Wrong PDU type.
        let mut wrong_ty = valid.clone();
        wrong_ty[0..4].copy_from_slice(&PDU_TYPE_CAPS.to_le_bytes());
        assert!(decode_monitor_layout(&wrong_ty).is_err());

        // Length smaller than header+meta or larger than slice.
        let mut short_len = valid.clone();
        short_len[4..8].copy_from_slice(&12u32.to_le_bytes());
        assert!(decode_monitor_layout(&short_len).is_err());
        let mut big_len = valid.clone();
        big_len[4..8].copy_from_slice(&100u32.to_le_bytes());
        assert!(decode_monitor_layout(&big_len).is_err());

        // Wrong MonitorLayoutSize.
        let mut bad_esize = valid.clone();
        bad_esize[8..12].copy_from_slice(&36u32.to_le_bytes());
        assert!(decode_monitor_layout(&bad_esize).is_err());

        // NumMonitors = 0, 17, and u32::MAX (overflow check).
        for count in [0u32, 17, u32::MAX] {
            let mut bad_cnt = valid.clone();
            bad_cnt[12..16].copy_from_slice(&count.to_le_bytes());
            assert!(decode_monitor_layout(&bad_cnt).is_err());
        }

        // Length mismatch against NumMonitors = 1.
        let mut extra = valid.clone();
        extra.extend_from_slice(&[0u8; 4]);
        let extra_len = extra.len() as u32;
        extra[4..8].copy_from_slice(&extra_len.to_le_bytes());
        assert!(decode_monitor_layout(&extra).is_err());

        // Width < 200, > 8192, odd, height < 200, > 8192.
        for (w, h) in [
            (198u32, 200u32),
            (8194, 200),
            (1281, 720),
            (1280, 199),
            (1280, 8193),
        ] {
            let mut m = valid.clone();
            m[28..32].copy_from_slice(&w.to_le_bytes());
            m[32..36].copy_from_slice(&h.to_le_bytes());
            assert!(decode_monitor_layout(&m).is_err());
        }

        // Invalid orientation.
        let mut bad_ori = valid.clone();
        bad_ori[44..48].copy_from_slice(&45u32.to_le_bytes());
        assert!(decode_monitor_layout(&bad_ori).is_err());

        // Missing primary.
        let mut no_pri = valid.clone();
        no_pri[16..20].copy_from_slice(&0u32.to_le_bytes());
        assert!(decode_monitor_layout(&no_pri).is_err());

        // Primary not at (0, 0).
        let mut moved_pri = valid.clone();
        moved_pri[20..24].copy_from_slice(&100u32.to_le_bytes());
        assert!(decode_monitor_layout(&moved_pri).is_err());

        // Coordinate overflow (left = i32::MAX).
        let mut ovf = valid.clone();
        ovf[16..20].copy_from_slice(&0u32.to_le_bytes());
        ovf[20..24].copy_from_slice(&(i32::MAX as u32).to_le_bytes());
        assert!(decode_monitor_layout(&ovf).is_err());

        // Duplicate primary across two monitors.
        let m1 = Monitor::new(0, 0, 800, 600, true);
        let m2 = Monitor::new(800, 0, 800, 600, false);
        let desktop = VirtualDesktop::new(&[m1, m2]).unwrap();
        let mut dup_pri = monitors_layout_pdu(&desktop, 100);
        dup_pri[16 + 40..20 + 40].copy_from_slice(&MONITOR_PRIMARY.to_le_bytes());
        assert!(decode_monitor_layout(&dup_pri).is_err());

        // Caps violation (area and monitor count).
        let small_caps = DisplayCaps {
            max_num_monitors: 1,
            max_monitor_area_factor_a: 800,
            max_monitor_area_factor_b: 600,
        };
        assert!(decode_monitor_layout_for_caps(&valid, &small_caps).is_err());
        let two_mon = monitors_layout_pdu(&desktop, 100);
        let one_mon_caps = DisplayCaps {
            max_num_monitors: 1,
            max_monitor_area_factor_a: 8192,
            max_monitor_area_factor_b: 8192,
        };
        assert!(decode_monitor_layout_for_caps(&two_mon, &one_mon_caps).is_err());
    }
}
