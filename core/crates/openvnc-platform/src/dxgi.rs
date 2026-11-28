//! Windows capture through DXGI Desktop Duplication (one monitor at a time).
//!
//! The GPU composes the frame; we copy it to a staging texture and read it
//! only when the DWM has presented something new. With no change on screen,
//! `AcquireNextFrame` times out and the framebuffer stays as it was.
//!
//! Limits: one monitor at a time (those of the default adapter), no rotation.
//! In sessions without a GPU (service, some RDP) creation fails and the
//! caller falls back to GDI.
#![allow(unsafe_code)]

use openvnc_core::{Error, Result};
use openvnc_framebuffer::Framebuffer;
use windows::core::Interface;
use windows::Win32::Foundation::HMODULE;
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D, D3D11_CPU_ACCESS_READ,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION,
    D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::{
    IDXGIAdapter, IDXGIDevice, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource,
    DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
};

use crate::ScreenCapture;

fn err(what: &str, e: windows::core::Error) -> Error {
    Error::Unsupported(format!("DXGI {what}: {e}"))
}

/// Capture through Desktop Duplication.
pub struct DxgiCapture {
    device: ID3D11Device,
    ctx: ID3D11DeviceContext,
    adapter: IDXGIAdapter,
    output: IDXGIOutput1,
    index: u8,
    count: u8,
    dup: IDXGIOutputDuplication,
    staging: Option<ID3D11Texture2D>,
    w: u16,
    h: u16,
    have_frame: bool,
    row: Vec<[u8; 4]>,
}

// SAFETY: the D3D11 device is free threaded; the immediate context and the
// duplication are only used by whoever holds `&mut self`, one thread at a time.
unsafe impl Send for DxgiCapture {}

fn open_output(adapter: &IDXGIAdapter, i: u8) -> Result<IDXGIOutput1> {
    // SAFETY: COM calls on a valid interface.
    unsafe {
        adapter
            .EnumOutputs(u32::from(i))
            .map_err(|e| err("EnumOutputs", e))?
            .cast()
            .map_err(|e| err("IDXGIOutput1", e))
    }
}

fn count_outputs(adapter: &IDXGIAdapter) -> u8 {
    // SAFETY: EnumOutputs returns an error when the list ends.
    (0u8..16)
        .take_while(|i| unsafe { adapter.EnumOutputs(u32::from(*i)) }.is_ok())
        .count() as u8
}

/// Publishes the monitor origin for the mouse injector.
fn publish_view(o: &IDXGIOutput1) {
    // SAFETY: GetDesc only writes to the returned struct.
    if let Ok(d) = unsafe { o.GetDesc() } {
        let r = d.DesktopCoordinates;
        crate::windows::set_view(Some((r.left, r.top)));
    }
}

fn output_size(o: &IDXGIOutput1) -> Result<(u16, u16)> {
    // SAFETY: GetDesc only writes to the returned struct.
    let d = unsafe { o.GetDesc() }.map_err(|e| err("GetDesc", e))?;
    let r = d.DesktopCoordinates;
    let (w, h) = (r.right - r.left, r.bottom - r.top);
    match (u16::try_from(w), u16::try_from(h)) {
        (Ok(w), Ok(h)) if w > 0 && h > 0 => Ok((w, h)),
        _ => Err(Error::Unsupported(format!("DXGI: invalid size {w}x{h}"))),
    }
}

impl DxgiCapture {
    /// Opens the duplication of the primary monitor.
    pub fn new() -> Result<Self> {
        let mut device = None;
        let mut ctx = None;
        // SAFETY: valid output pointers; the rest are plain values.
        unsafe {
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut ctx),
            )
        }
        .map_err(|e| err("D3D11CreateDevice", e))?;
        let device: ID3D11Device =
            device.ok_or_else(|| Error::Unsupported("DXGI: no device".into()))?;
        let ctx = ctx.ok_or_else(|| Error::Unsupported("DXGI: no context".into()))?;
        let dxgi: IDXGIDevice = device.cast().map_err(|e| err("IDXGIDevice", e))?;
        // SAFETY: COM calls on valid interfaces.
        // SAFETY: COM call on a valid interface.
        let adapter = unsafe { dxgi.GetAdapter() }.map_err(|e| err("GetAdapter", e))?;
        let output = open_output(&adapter, 0)?;
        let count = count_outputs(&adapter).max(1);
        let (w, h) = output_size(&output)?;
        publish_view(&output);
        // SAFETY: valid device and output.
        let dup =
            unsafe { output.DuplicateOutput(&device) }.map_err(|e| err("DuplicateOutput", e))?;
        Ok(DxgiCapture {
            device,
            ctx,
            adapter,
            output,
            index: 0,
            count,
            dup,
            staging: None,
            w,
            h,
            have_frame: false,
            row: vec![[0; 4]; usize::from(w)],
        })
    }

    fn reopen(&mut self) -> Result<()> {
        // SAFETY: valid device and output.
        self.dup = unsafe { self.output.DuplicateOutput(&self.device) }
            .map_err(|e| err("DuplicateOutput", e))?;
        self.have_frame = false;
        Ok(())
    }

    fn staging_for(&mut self, src: &ID3D11Texture2D) -> Result<ID3D11Texture2D> {
        if let Some(s) = &self.staging {
            return Ok(s.clone());
        }
        let mut d = D3D11_TEXTURE2D_DESC::default();
        // SAFETY: GetDesc only writes to `d`.
        unsafe { src.GetDesc(&mut d) };
        d.Usage = D3D11_USAGE_STAGING;
        d.BindFlags = 0;
        d.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
        d.MiscFlags = 0;
        d.MipLevels = 1;
        d.ArraySize = 1;
        let mut t = None;
        // SAFETY: valid description, valid output pointer.
        unsafe { self.device.CreateTexture2D(&d, None, Some(&mut t)) }
            .map_err(|e| err("CreateTexture2D", e))?;
        let t = t.ok_or_else(|| Error::Unsupported("DXGI: no texture".into()))?;
        self.staging = Some(t.clone());
        Ok(t)
    }
}

impl ScreenCapture for DxgiCapture {
    fn size(&self) -> (u16, u16) {
        (self.w, self.h)
    }

    fn screens(&self) -> (u8, u8) {
        (self.index, self.count)
    }

    fn select_screen(&mut self, index: u8) -> Result<()> {
        self.count = count_outputs(&self.adapter).max(1);
        if index >= self.count || index == self.index {
            return Ok(());
        }
        let output = open_output(&self.adapter, index)?;
        // SAFETY: valid device and output.
        let dup = unsafe { output.DuplicateOutput(&self.device) }
            .map_err(|e| err("DuplicateOutput", e))?;
        (self.w, self.h) = output_size(&output)?;
        publish_view(&output);
        self.output = output;
        self.dup = dup;
        self.index = index;
        self.staging = None;
        self.have_frame = false;
        self.row = vec![[0; 4]; usize::from(self.w)];
        Ok(())
    }

    fn capture(&mut self, fb: &mut Framebuffer) -> Result<bool> {
        let size = output_size(&self.output)?;
        if size != (self.w, self.h) {
            (self.w, self.h) = size;
            self.staging = None;
            self.row = vec![[0; 4]; usize::from(self.w)];
            self.reopen()?;
            return Ok(false);
        }
        if (fb.width(), fb.height()) != (self.w, self.h) {
            return Ok(false);
        }
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut res: Option<IDXGIResource> = None;
        // up to 100 ms; the server loop already controls the pace
        let timeout = if self.have_frame { 100 } else { 500 };
        // SAFETY: valid output pointers.
        match unsafe { self.dup.AcquireNextFrame(timeout, &mut info, &mut res) } {
            Ok(()) => {}
            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => return Ok(true),
            Err(e) if e.code() == DXGI_ERROR_ACCESS_LOST => {
                // mode change, UAC, lock screen
                self.reopen()?;
                return Ok(true);
            }
            Err(e) => return Err(err("AcquireNextFrame", e)),
        }
        let out = (|| -> Result<()> {
            // only the cursor moved: same image
            if info.LastPresentTime == 0 && self.have_frame {
                return Ok(());
            }
            let tex: ID3D11Texture2D = res
                .as_ref()
                .ok_or_else(|| Error::Unsupported("DXGI: empty frame".into()))?
                .cast()
                .map_err(|e| err("textura", e))?;
            let st = self.staging_for(&tex)?;
            let mut m = D3D11_MAPPED_SUBRESOURCE::default();
            // SAFETY: textures of the same size/format; the Map is undone
            // below; reads limited to the `RowPitch * h` mapped bytes.
            unsafe {
                self.ctx.CopyResource(&st, &tex);
                self.ctx
                    .Map(&st, 0, D3D11_MAP_READ, 0, Some(&mut m))
                    .map_err(|e| err("Map", e))?;
                let pitch = m.RowPitch as usize;
                let w = usize::from(self.w);
                let data =
                    std::slice::from_raw_parts(m.pData as *const u8, pitch * usize::from(self.h));
                for y in 0..self.h {
                    let src = &data[usize::from(y) * pitch..][..w * 4];
                    for (p, s) in self.row.iter_mut().zip(src.chunks_exact(4)) {
                        *p = [s[2], s[1], s[0], 255]; // BGRA
                    }
                    fb.put_rgba_row(0, y, &self.row);
                }
                self.ctx.Unmap(&st, 0);
            }
            self.have_frame = true;
            Ok(())
        })();
        // SAFETY: frame acquired above.
        let _ = unsafe { self.dup.ReleaseFrame() };
        out.map(|()| true)
    }

    fn name(&self) -> &'static str {
        "dxgi-duplication"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openvnc_framebuffer::DEFAULT_MAX_BYTES;

    /// Touches the real screen: only runs with `--ignored`. Does not inspect the content.
    #[test]
    #[ignore]
    fn captures_primary_output() {
        let mut c = DxgiCapture::new().expect("DXGI");
        let (w, h) = c.size();
        let mut fb = Framebuffer::new(w, h, DEFAULT_MAX_BYTES).unwrap();
        let t = std::time::Instant::now();
        for _ in 0..10 {
            assert!(c.capture(&mut fb).unwrap());
        }
        eprintln!("{w}x{h}, 10 captures in {:?}", t.elapsed());
        assert!(c.have_frame);
    }
}
