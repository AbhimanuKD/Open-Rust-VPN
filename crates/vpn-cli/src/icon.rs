/// Renders the Guru Yantra tray/window icon in crimson RED (disconnected) or emerald GREEN (connected).
pub fn guru_yantra_rgba_colored(size: u32, connected: bool) -> Vec<u8> {
    let (er, eg, eb) = if connected {
        (16u8, 185u8, 129u8)
    } else {
        (239u8, 68u8, 68u8)
    };
    let (br_c, bg_c, bb_c) = if connected {
        (110u8, 231u8, 183u8)
    } else {
        (255u8, 26u8, 64u8)
    };
    let mut pixels = vec![0u8; (size * size * 4) as usize];
    let s = size as f32;

    let set_px = |buf: &mut [u8], x: u32, y: u32, r: u8, g: u8, b: u8, a: u8| {
        if x < size && y < size {
            let idx = ((y * size + x) * 4) as usize;
            let src_a = a as f32 / 255.0;
            let inv_a = 1.0 - src_a;
            buf[idx] = (r as f32 * src_a + buf[idx] as f32 * inv_a) as u8;
            buf[idx + 1] = (g as f32 * src_a + buf[idx + 1] as f32 * inv_a) as u8;
            buf[idx + 2] = (b as f32 * src_a + buf[idx + 2] as f32 * inv_a) as u8;
            buf[idx + 3] = (a as f32 + buf[idx + 3] as f32 * inv_a).min(255.0) as u8;
        }
    };

    // Distance from point (px, py) to line segment (x1, y1)-(x2, y2).
    let dist_to_seg = |px: f32, py: f32, x1: f32, y1: f32, x2: f32, y2: f32| -> f32 {
        let dx = x2 - x1;
        let dy = y2 - y1;
        let len_sq = dx * dx + dy * dy;
        let t = if len_sq > 0.0 {
            ((px - x1) * dx + (py - y1) * dy) / len_sq
        } else {
            0.0
        }
        .clamp(0.0, 1.0);
        let cx = x1 + t * dx;
        let cy = y1 + t * dy;
        ((px - cx).powi(2) + (py - cy).powi(2)).sqrt()
    };

    let scale = s / 100.0;
    let d1 = (14.0 * scale, 28.0 * scale);
    let d2 = (86.0 * scale, 28.0 * scale);
    let d3 = (50.0 * scale, 88.0 * scale);
    let u1 = (14.0 * scale, 68.0 * scale);
    let u2 = (86.0 * scale, 68.0 * scale);
    let u3 = (50.0 * scale, 12.0 * scale);
    let bindu = (50.0 * scale, 48.0 * scale);

    for y in 0..size {
        for x in 0..size {
            let px = x as f32 + 0.5;
            let py = y as f32 + 0.5;

            // Rounded dark slate badge background
            let r = 18.0 * scale;
            let in_rounded = if px < r && py < r {
                (px - r).powi(2) + (py - r).powi(2) <= r * r
            } else if px > s - r && py < r {
                (px - (s - r)).powi(2) + (py - r).powi(2) <= r * r
            } else if px < r && py > s - r {
                (px - r).powi(2) + (py - (s - r)).powi(2) <= r * r
            } else if px > s - r && py > s - r {
                (px - (s - r)).powi(2) + (py - (s - r)).powi(2) <= r * r
            } else {
                true
            };
            if in_rounded {
                set_px(&mut pixels, x, y, 11, 15, 23, 255);
            } else {
                continue;
            }

            // Crimson Guru Yantra edges (downward + upward triangle)
            let edges = [
                dist_to_seg(px, py, d1.0, d1.1, d2.0, d2.1),
                dist_to_seg(px, py, d2.0, d2.1, d3.0, d3.1),
                dist_to_seg(px, py, d3.0, d3.1, d1.0, d1.1),
                dist_to_seg(px, py, u1.0, u1.1, u2.0, u2.1),
                dist_to_seg(px, py, u2.0, u2.1, u3.0, u3.1),
                dist_to_seg(px, py, u3.0, u3.1, u1.0, u1.1),
            ];
            let min_edge = edges.into_iter().fold(f32::MAX, f32::min);
            let line_half = 3.2 * scale;
            if min_edge <= line_half + 1.0 {
                let alpha = ((line_half + 1.0 - min_edge).clamp(0.0, 1.0) * 255.0) as u8;
                set_px(&mut pixels, x, y, er, eg, eb, alpha);
            } else if min_edge <= line_half + 3.5 {
                let glow = ((1.0 - (min_edge - line_half) / 3.5) * 90.0) as u8;
                set_px(&mut pixels, x, y, er, eg, eb, glow);
            }

            // Central Bindu dot (green when connected, crimson when disconnected)
            let bd = ((px - bindu.0).powi(2) + (py - bindu.1).powi(2)).sqrt();
            let br = 5.5 * scale;
            if bd <= br + 1.0 {
                let alpha = ((br + 1.0 - bd).clamp(0.0, 1.0) * 255.0) as u8;
                set_px(&mut pixels, x, y, br_c, bg_c, bb_c, alpha);
            }
        }
    }

    pixels
}
