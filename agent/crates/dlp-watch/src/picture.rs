//! A picture of a screen made ready to be sent (WT-03), in 480p: the recordings are kept for months, so a picture is
//! as light as it can be and still show what the person does (decision of the owner of 25.11.2026: «видео должны
//! весить как можно меньше, качество 480»). The screen is reduced until its shorter side is at most 480 points and
//! its longer side at most 854; the JPEG quality is lowered further only for a picture that would otherwise be
//! larger than the server accepts. Small print is not readable at this size: the program and the title of the
//! window in front travel beside every picture. Nothing here touches the screen itself: the pixels come from
//! [`crate::screen`].

use jpeg_encoder::{ColorType, Encoder};

/// The frame a picture is kept within: 480p. A screen that stands upright keeps its 480 points across.
pub const SHORT_SIDE: i32 = 480;
pub const LONG_SIDE: i32 = 854;
/// The largest picture the server accepts.
pub const MAX_FRAME_BYTES: usize = 1536 * 1024;
/// The quality of a recorded frame, and those tried after it when the picture is too large.
pub const QUALITIES: [u8; 3] = [45, 32, 22];
/// A live picture is encoded a little coarser than a recorded frame, so that two pictures a second stay light
/// for the computer and the network.
pub const LIVE_QUALITIES: [u8; 3] = [40, 30, 20];

/// One monitor of one capture, ready to be sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedFrame {
    pub monitor: i32,
    pub monitors: i32,
    pub width: i32,
    pub height: i32,
    pub jpeg: Vec<u8>,
}

/// The pixels of a screen as Windows gives them: four bytes each (blue, green, red, one unused), rows from the top.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pixels {
    pub width: usize,
    pub height: usize,
    pub bgra: Vec<u8>,
}

/// The size a picture is kept in: its own when it lies within the frame, or reduced in proportion until it does.
pub fn fit(width: i32, height: i32) -> (i32, i32) {
    let (long, short) = (width.max(height), width.min(height));
    if long <= 0 || short <= 0 {
        return (width, height);
    }
    let share = (f64::from(LONG_SIDE) / f64::from(long)).min(f64::from(SHORT_SIDE) / f64::from(short));
    if share >= 1.0 {
        return (width, height);
    }
    let reduced = |side: i32| ((f64::from(side) * share).round_ties_even() as i32).max(1);
    (reduced(width), reduced(height))
}

/// Fixed-point weights add up to this.
const WHOLE: u32 = 1 << 14;

/// For every point of the reduced line: the first point of the full line under it and how much of each point
/// under it counts. Every point of the screen counts in full, the outermost rows and columns too, so the edges
/// of the picture do not come out dark.
fn spans(source: usize, target: usize) -> Vec<(usize, Vec<u32>)> {
    let scale = source as f64 / target as f64;
    (0..target)
        .map(|index| {
            let (start, end) = (index as f64 * scale, (index + 1) as f64 * scale);
            let first = start.floor() as usize;
            let last = ((end.ceil() as usize).max(first + 1) - 1).min(source - 1);
            let mut weights: Vec<u32> =
                (first..=last).map(|point| (((end.min((point + 1) as f64) - start.max(point as f64)).max(0.0) / scale) * f64::from(WHOLE)).round() as u32).collect();
            // Rounding must not make the picture lighter or darker: the largest share takes the difference.
            let sum: u32 = weights.iter().sum();
            if let Some(largest) = weights.iter_mut().max_by_key(|weight| **weight) {
                *largest = (*largest + WHOLE).saturating_sub(sum);
            }
            (first, weights)
        })
        .collect()
}

/// Reduces a picture by averaging the points under every point of the result; gives three bytes a point
/// (blue, green, red).
fn reduce(screen: &Pixels, width: usize, height: usize) -> Vec<u8> {
    let columns = spans(screen.width, width);
    let mut narrowed = vec![0u8; screen.height * width * 3];
    for (row, line) in screen.bgra.chunks_exact(screen.width * 4).enumerate() {
        let out = &mut narrowed[row * width * 3..(row + 1) * width * 3];
        for (point, (first, weights)) in out.as_chunks_mut::<3>().0.iter_mut().zip(&columns) {
            let mut sums = [WHOLE / 2; 3];
            for (pixel, weight) in line[first * 4..].as_chunks::<4>().0.iter().zip(weights) {
                for channel in 0..3 {
                    sums[channel] += u32::from(pixel[channel]) * weight;
                }
            }
            for channel in 0..3 {
                point[channel] = (sums[channel] >> 14) as u8;
            }
        }
    }
    let stride = width * 3;
    let mut reduced = vec![0u8; height * stride];
    let mut sums = vec![0u32; stride];
    for (out, (first, weights)) in reduced.chunks_exact_mut(stride).zip(&spans(screen.height, height)) {
        sums.fill(WHOLE / 2);
        for (line, weight) in narrowed[first * stride..].chunks_exact(stride).zip(weights) {
            for (sum, value) in sums.iter_mut().zip(line) {
                *sum += u32::from(*value) * weight;
            }
        }
        for (value, sum) in out.iter_mut().zip(&sums) {
            *value = (sum >> 14) as u8;
        }
    }
    reduced
}

/// Reduces and encodes one picture: its size and the JPEG. `None` when even the lowest quality does not fit the
/// size the server accepts, or the pixels are not those of a picture.
pub fn to_jpeg(screen: &Pixels, qualities: &[u8]) -> Option<(i32, i32, Vec<u8>)> {
    within(screen, qualities, MAX_FRAME_BYTES)
}

fn within(screen: &Pixels, qualities: &[u8], limit: usize) -> Option<(i32, i32, Vec<u8>)> {
    if screen.width == 0 || screen.height == 0 || screen.bgra.len() != screen.width * screen.height * 4 {
        return None;
    }
    let (width, height) = fit(i32::try_from(screen.width).ok()?, i32::try_from(screen.height).ok()?);
    let (encoded_width, encoded_height) = (u16::try_from(width).ok()?, u16::try_from(height).ok()?);
    let reduced = ((width as usize, height as usize) != (screen.width, screen.height)).then(|| reduce(screen, width as usize, height as usize));
    for quality in qualities {
        let mut jpeg = Vec::new();
        let mut encoder = Encoder::new(&mut jpeg, *quality);
        // Tables made for this very picture: a few percent lighter for a little more work on a small picture.
        encoder.set_optimized_huffman_tables(true);
        let encoded = match &reduced {
            Some(pixels) => encoder.encode(pixels, encoded_width, encoded_height, ColorType::Bgr),
            None => encoder.encode(&screen.bgra, encoded_width, encoded_height, ColorType::Bgra),
        };
        if encoded.is_ok() && jpeg.len() <= limit {
            return Some((width, height, jpeg));
        }
    }
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn is_jpeg(bytes: &[u8]) -> bool {
        bytes.len() > 4 && bytes.starts_with(&[0xFF, 0xD8, 0xFF]) && bytes.ends_with(&[0xFF, 0xD9])
    }

    /// The size a JPEG says it has (its frame header).
    pub(crate) fn measure(jpeg: &[u8]) -> Option<(i32, i32)> {
        let mut at = 2;
        while at + 9 < jpeg.len() && jpeg[at] == 0xFF {
            let (marker, length) = (jpeg[at + 1], usize::from(u16::from_be_bytes([jpeg[at + 2], jpeg[at + 3]])));
            if (0xC0..=0xCF).contains(&marker) && ![0xC4, 0xC8, 0xCC].contains(&marker) {
                let height = u16::from_be_bytes([jpeg[at + 5], jpeg[at + 6]]);
                let width = u16::from_be_bytes([jpeg[at + 7], jpeg[at + 8]]);
                return Some((i32::from(width), i32::from(height)));
            }
            at += 2 + length;
        }
        None
    }

    /// A screen of one colour with a rectangle of another.
    pub(crate) fn drawn(width: usize, height: usize) -> Pixels {
        let mut bgra = Vec::with_capacity(width * height * 4);
        for y in 0..height {
            for x in 0..width {
                let white = (200..1400).contains(&x) && (200..900).contains(&y);
                bgra.extend_from_slice(if white { &[255, 255, 255, 0] } else { &[180, 130, 70, 0] });
            }
        }
        Pixels { width, height, bgra }
    }

    #[test]
    fn a_screen_is_reduced_in_proportion_to_480p() {
        assert_eq!(fit(1920, 1080), (853, 480));
        assert_eq!(fit(3840, 2160), (853, 480));
        assert_eq!(fit(1366, 768), (854, 480));
        assert_eq!(fit(1280, 1024), (600, 480));
        assert_eq!(fit(1920, 1200), (768, 480));
        // A very wide screen is held by its width, an upright one keeps 480 points across.
        assert_eq!(fit(3440, 1440), (854, 357));
        assert_eq!(fit(1080, 1920), (480, 853));
        assert_eq!(fit(30000, 2), (854, 1));
        // What lies within the frame stays as it is.
        assert_eq!(fit(854, 480), (854, 480));
        assert_eq!(fit(640, 480), (640, 480));
        assert_eq!(fit(480, 800), (480, 800));
    }

    #[test]
    fn a_screen_becomes_a_light_jpeg_of_480_points() {
        let wide = drawn(2560, 1440);
        let (width, height, jpeg) = to_jpeg(&wide, &QUALITIES).unwrap();
        assert_eq!((width, height), (853, 480));
        assert!(is_jpeg(&jpeg) && jpeg.len() <= MAX_FRAME_BYTES);
        assert_eq!(measure(&jpeg), Some((853, 480)));
        // The same screen at its full size and at the quality of before is many times heavier.
        let mut full = Vec::new();
        Encoder::new(&mut full, 60).encode(&wide.bgra, 2560, 1440, ColorType::Bgra).unwrap();
        assert!(jpeg.len() * 5 < full.len(), "{} against {}", jpeg.len(), full.len());
        // A screen that fits is encoded as it is, and the same screen gives the same bytes (WT-14 rests on it).
        let small = drawn(800, 450);
        let (width, height, first) = to_jpeg(&small, &QUALITIES).unwrap();
        assert_eq!((width, height, measure(&first)), (800, 450, Some((800, 450))));
        assert_eq!(to_jpeg(&small, &QUALITIES).unwrap().2, first);
        // A coarser encoding is smaller.
        assert!(to_jpeg(&small, &LIVE_QUALITIES).unwrap().2.len() < first.len());
    }

    #[test]
    fn reducing_averages_the_points_and_keeps_the_edges_as_bright_as_the_rest() {
        // Columns of black and white, two points each way: half the size is an even grey, the edges too.
        let (width, height) = (8, 4);
        let bgra: Vec<u8> = (0..width * height).flat_map(|n| if n % 2 == 0 { [0, 0, 0, 0] } else { [255, 255, 255, 0] }).collect();
        let grey = reduce(&Pixels { width, height, bgra }, 4, 2);
        assert_eq!(grey.len(), 4 * 2 * 3);
        assert!(grey.iter().all(|value| (127..=128).contains(value)), "{grey:?}");
        // One colour stays that colour at any ratio.
        let plain = Pixels { width: 7, height: 5, bgra: [10, 200, 90, 0].repeat(35) };
        assert!(reduce(&plain, 3, 2).as_chunks::<3>().0.iter().all(|point| *point == [10, 200, 90]));
        // Each channel is averaged by itself.
        let two = Pixels { width: 2, height: 1, bgra: vec![0, 100, 200, 0, 100, 200, 0, 0] };
        assert_eq!(reduce(&two, 1, 1), [50, 150, 100]);
    }

    #[test]
    fn the_quality_is_lowered_only_for_a_picture_that_would_be_too_large() {
        // Noise does not compress well: the same picture is tried coarser until it fits, and not sent if it never does.
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        let noise: Vec<u8> = (0..256 * 256 * 4)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        let noise = Pixels { width: 256, height: 256, bgra: noise };
        let size = |quality: u8| within(&noise, &[quality], usize::MAX).unwrap().2.len();
        let (fine, middle, coarse) = (size(QUALITIES[0]), size(QUALITIES[1]), size(QUALITIES[2]));
        assert!(fine > middle && middle > coarse);
        assert_eq!(within(&noise, &QUALITIES, fine).unwrap().2.len(), fine);
        assert_eq!(within(&noise, &QUALITIES, fine - 1).unwrap().2.len(), middle);
        assert_eq!(within(&noise, &QUALITIES, middle - 1).unwrap().2.len(), coarse);
        assert_eq!(within(&noise, &QUALITIES, coarse - 1), None);
        assert_eq!(to_jpeg(&noise, &QUALITIES).unwrap().2.len(), fine);
        assert_eq!(to_jpeg(&Pixels { width: 0, height: 0, bgra: Vec::new() }, &QUALITIES), None);
        assert_eq!(to_jpeg(&Pixels { width: 4, height: 4, bgra: vec![0; 7] }, &QUALITIES), None);
    }
}
