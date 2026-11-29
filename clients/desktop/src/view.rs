//! Zoom and position of the remote image: pinch to zoom, two fingers to move
//! the zoomed image.

use eframe::egui::{self, Pos2, Rect, Vec2};

const MAX_ZOOM: f32 = 8.0;

/// Per connection view state.
pub(crate) struct View {
    zoom: f32,
    /// Offset of the image center from the area center.
    pan: Vec2,
    /// Virtual cursor last seen, to follow it when it moves.
    cursor: (u16, u16),
    /// A two-finger gesture happened and a finger is still down.
    pub gesture: bool,
}

impl Default for View {
    fn default() -> Self {
        View {
            zoom: 1.0,
            pan: Vec2::ZERO,
            cursor: (0, 0),
            gesture: false,
        }
    }
}

/// Zooms by `factor` keeping the point `at` (relative to the area center)
/// under the fingers.
fn zoom_at(zoom: f32, pan: Vec2, factor: f32, at: Vec2) -> (f32, Vec2) {
    let new = (zoom * factor).clamp(1.0, MAX_ZOOM);
    (new, at - (at - pan) * (new / zoom))
}

/// Keeps the image covering the area (centered while it is smaller).
fn limit(pan: Vec2, image: Vec2, area: Vec2) -> Vec2 {
    let max = ((image - area) / 2.0).max(Vec2::ZERO);
    pan.clamp(-max, max)
}

impl View {
    /// Whether two fingers move the image instead of scrolling the remote.
    pub fn zoomed(&self) -> bool {
        self.zoom > 1.01
    }

    /// Applies this frame's gesture and returns where to draw the image.
    /// `fitted` is the image size at zoom 1; `cursor` is the virtual mouse
    /// position (remote pixels) and the remote size.
    pub fn place(
        &mut self,
        ui: &egui::Ui,
        area: Rect,
        fitted: Vec2,
        cursor: Option<((u16, u16), Vec2)>,
    ) -> Rect {
        let (multi, down) = ui.input(|i| (i.multi_touch(), i.pointer.any_down()));
        if let Some(m) = multi.filter(|m| area.contains(m.center_pos)) {
            self.gesture = true;
            if (m.zoom_delta - 1.0).abs() > 0.005 {
                let at: Pos2 = m.center_pos;
                (self.zoom, self.pan) =
                    zoom_at(self.zoom, self.pan, m.zoom_delta, at - area.center());
            }
            if self.zoomed() {
                self.pan += m.translation_delta;
            }
        } else if !down {
            self.gesture = false;
        }
        let image = fitted * self.zoom;
        if let Some((at, remote)) = cursor {
            if at != self.cursor && self.zoomed() {
                // keep the virtual cursor in sight
                let offset = Vec2::new(
                    (f32::from(at.0) / remote.x - 0.5) * image.x,
                    (f32::from(at.1) / remote.y - 0.5) * image.y,
                );
                let half = (area.size() / 2.0 - Vec2::splat(32.0)).max(Vec2::ZERO);
                self.pan = (self.pan + offset).clamp(-half, half) - offset;
            }
            self.cursor = at;
        }
        self.pan = limit(self.pan, image, area.size());
        Rect::from_center_size(area.center() + self.pan, image)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zoom_keeps_the_point_under_the_fingers() {
        let at = Vec2::new(100.0, 50.0);
        let (z, pan) = zoom_at(1.0, Vec2::ZERO, 2.0, at);
        assert_eq!((z, pan), (2.0, Vec2::new(-100.0, -50.0)));
        assert_eq!(zoom_at(1.0, Vec2::ZERO, 0.5, at), (1.0, Vec2::ZERO));
    }

    #[test]
    fn pan_stays_inside_the_image() {
        let area = Vec2::new(100.0, 100.0);
        let p = limit(Vec2::new(500.0, 500.0), Vec2::new(300.0, 50.0), area);
        assert_eq!(p, Vec2::new(100.0, 0.0));
    }
}
