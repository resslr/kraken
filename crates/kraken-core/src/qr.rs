/// Reads every QR code in an RGBA image, trying it inverted for dark pages.
pub fn read(rgba: &[u8], width: usize) -> Vec<String> {
    if width == 0 || rgba.len() < width * 4 {
        return Vec::new();
    }
    let height = rgba.len() / 4 / width;
    let luma = |x: usize, y: usize| {
        let p = &rgba[(y * width + x) * 4..][..3];
        ((u32::from(p[0]) * 299 + u32::from(p[1]) * 587 + u32::from(p[2]) * 114) / 1000) as u8
    };
    let scan = |invert: u8| -> Vec<String> {
        let mut img = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| luma(x, y) ^ invert);
        img.detect_grids().iter().filter_map(|g| g.decode().ok()).map(|(_, text)| text).collect()
    };
    let found = scan(0);
    if found.is_empty() { scan(255) } else { found }
}
