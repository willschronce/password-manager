const GREEN: [u8; 3] = [0x16, 0xA3, 0x4A];
const WHITE: [u8; 3] = [0xFF, 0xFF, 0xFF];
const CIRCLE_RADIUS: f32 = 0.46;
const STROKE: f32 = 0.030;

pub fn rgba(size: u32) -> Vec<u8> {
    let n = size as usize;
    let mut out = vec![0u8; n * n * 4];
    let s = size as f32;
    // Antialiasing width: about one pixel, measured in the 0..1 coordinates.
    let aa = 1.0 / s;

    for py in 0..n {
        for px in 0..n {
            // The pixel's center, in coordinates that run 0..1 across the icon.
            let x = (px as f32 + 0.5) / s;
            let y = (py as f32 + 0.5) / s;

            let circle = coverage(distance(x, y, 0.5, 0.5) - CIRCLE_RADIUS, aa);
            if circle <= 0.0 {
                continue; // outside the circle: leave it transparent
            }
            let letter = letters(x, y, aa);

            let idx = (py * n + px) * 4;
            for c in 0..3 {
                let g = f32::from(GREEN[c]);
                let w = f32::from(WHITE[c]);
                // White letters painted over the green circle.
                out[idx + c] = (g + (w - g) * letter).round() as u8;
            }
            out[idx + 3] = (circle * 255.0).round() as u8;
        }
    }
    out
}

fn distance(x: f32, y: f32, cx: f32, cy: f32) -> f32 {
    ((x - cx).powi(2) + (y - cy).powi(2)).sqrt()
}

fn coverage(signed_distance: f32, aa: f32) -> f32 {
    (0.5 - signed_distance / aa).clamp(0.0, 1.0)
}

fn segment_distance(x: f32, y: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let (dx, dy) = (bx - ax, by - ay);
    let len2 = dx * dx + dy * dy;
    let t =
        if len2 == 0.0 { 0.0 } else { (((x - ax) * dx + (y - ay) * dy) / len2).clamp(0.0, 1.0) };
    distance(x, y, ax + t * dx, ay + t * dy)
}

fn letters(x: f32, y: f32, aa: f32) -> f32 {
    // The letters sit on a baseline, with a descender for the p's stem.
    let x_height_top = 0.36;
    let baseline = 0.575;
    let descender = 0.70;

    // 'p': a stem with a round bowl on its right.
    let p_stem = segment_distance(x, y, 0.249, x_height_top, 0.249, descender) - STROKE;
    let bowl_center = (x_height_top + baseline) / 2.0;
    let bowl_radius = (baseline - x_height_top) / 2.0;
    let p_bowl = (distance(x, y, 0.249 + bowl_radius, bowl_center) - bowl_radius).abs() - STROKE;
    let p = p_stem.min(p_bowl);

    // 'm': a full-height left stem, two arches, and a stem under each arch.
    let arch = 0.058; // arch radius; stems are two arch-widths apart
    let xm0 = 0.55;
    let xm1 = xm0 + 2.0 * arch;
    let xm2 = xm0 + 4.0 * arch;
    let spring = x_height_top + arch; // where the arches meet the stems

    let m_left = segment_distance(x, y, xm0, x_height_top, xm0, baseline) - STROKE;
    let m_mid = segment_distance(x, y, xm1, spring, xm1, baseline) - STROKE;
    let m_right = segment_distance(x, y, xm2, spring, xm2, baseline) - STROKE;
    // Each arch is the top half of a ring; below the spring line the stems
    // continue and cover the join.
    let arch1 = if y <= spring {
        (distance(x, y, xm0 + arch, spring) - arch).abs() - STROKE
    } else {
        f32::INFINITY
    };
    let arch2 = if y <= spring {
        (distance(x, y, xm1 + arch, spring) - arch).abs() - STROKE
    } else {
        f32::INFINITY
    };
    let m = m_left.min(m_mid).min(m_right).min(arch1).min(arch2);

    coverage(p.min(m), aa)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_square_rgba_of_the_requested_size() {
        let size = 32;
        let pixels = rgba(size);
        assert_eq!(pixels.len(), (size * size * 4) as usize);
    }

    #[test]
    fn the_corner_is_transparent_and_the_circle_is_opaque_green() {
        let size = 64;
        let pixels = rgba(size);
        let at = |x: u32, y: u32| {
            let i = ((y * size + x) * 4) as usize;
            [pixels[i], pixels[i + 1], pixels[i + 2], pixels[i + 3]]
        };
        // A corner is outside the circle, so fully transparent.
        assert_eq!(at(0, 0)[3], 0);
        // A point well inside the circle, above the letters, is opaque green.
        let inside = at(size / 2, size / 6);
        assert_eq!(inside[3], 255);
        assert_eq!([inside[0], inside[1], inside[2]], GREEN);
    }

    #[test]
    fn there_are_white_letter_pixels() {
        let size = 128;
        let pixels = rgba(size);
        let white = pixels
            .as_chunks::<4>()
            .0
            .iter()
            .any(|p| p[0] > 240 && p[1] > 240 && p[2] > 240 && p[3] == 255);
        assert!(white, "the white 'pm' should be drawn");
    }
}
