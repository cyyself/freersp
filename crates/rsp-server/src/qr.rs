//! QR code rendering of activation codes (PNG, SVG, terminal).

use anyhow::{Context, Result};
use qrcode::{render::svg, render::unicode, EcLevel, QrCode};

fn code(data: &str) -> Result<QrCode> {
    QrCode::with_error_correction_level(data.as_bytes(), EcLevel::M).context("encoding QR code")
}

pub fn svg(data: &str) -> Result<String> {
    Ok(code(data)?
        .render::<svg::Color<'_>>()
        .min_dimensions(256, 256)
        .quiet_zone(true)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build())
}

/// Terminal rendering with half-block characters.
pub fn terminal(data: &str) -> Result<String> {
    Ok(code(data)?
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build())
}

/// 8-bit grayscale PNG, `scale` pixels per module, 4-module quiet zone.
pub fn png(data: &str, scale: u32) -> Result<Vec<u8>> {
    let c = code(data)?;
    let w = c.width() as u32;
    let colors = c.to_colors();
    let quiet = 4u32;
    let size = (w + 2 * quiet) * scale;
    let mut pixels = vec![255u8; (size * size) as usize];
    for y in 0..w {
        for x in 0..w {
            if colors[(y * w + x) as usize] == qrcode::Color::Dark {
                for dy in 0..scale {
                    let row = ((y + quiet) * scale + dy) * size;
                    for dx in 0..scale {
                        pixels[(row + (x + quiet) * scale + dx) as usize] = 0;
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, size, size);
        enc.set_color(png::ColorType::Grayscale);
        enc.set_depth(png::BitDepth::Eight);
        let mut wr = enc.write_header()?;
        wr.write_image_data(&pixels)?;
    }
    Ok(out)
}

/// Write `order-<order_id>.png` and `.svg` into `dir`; returns the paths.
/// A QR code is a usable activation code: the files are readable by the
/// owner only, a new directory is private, a directory anyone can write to
/// (without the sticky bit) is refused, and the names do not carry the
/// matching ID.  Existing files are replaced by renaming, never written through.
pub fn write_files(dir: &std::path::Path, order_id: i64, ac: &str) -> Result<(std::path::PathBuf, std::path::PathBuf)> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir)?.permissions().mode();
        if mode & 0o002 != 0 && mode & 0o1000 == 0 {
            anyhow::bail!("{} is writable by every user: write the QR codes into a private directory", dir.display());
        }
    }
    let p = dir.join(format!("order-{order_id}.png"));
    let s = dir.join(format!("order-{order_id}.svg"));
    write_private(&p, &png(ac, 8)?)?;
    write_private(&s, svg(ac)?.as_bytes())?;
    Ok((p, s))
}

/// Write a file readable by its owner only: a new 0600 file next to it,
/// renamed over the old one (an existing file's mode or a symlink at the
/// path never decides who can read the new content).
pub fn write_private(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let dir = path.parent().unwrap_or(std::path::Path::new("."));
    let tmp = dir.join(format!(".{}.{}.tmp", path.file_name().and_then(|n| n.to_str()).unwrap_or("qr"), hex::encode(rsp_crypto::random_bytes::<6>())));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
    let r = f.write_all(data).and_then(|_| f.sync_all()).and_then(|_| std::fs::rename(&tmp, path));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r.with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn renders() {
        let ac = "LPA:1$testsmdpplus1.example.com$ABCDE-FGHJK-LMNPQ-RSTUV-WXYZ2";
        let p = super::png(ac, 4).unwrap();
        assert_eq!(&p[..8], b"\x89PNG\r\n\x1a\n");
        assert!(super::svg(ac).unwrap().contains("<svg"));
        assert!(!super::terminal(ac).unwrap().is_empty());
    }

    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let ac = "LPA:1$testsmdpplus1.example.com$ABCDE-FGHJK-LMNPQ-RSTUV-WXYZ2";
        let base = std::env::temp_dir().join(format!("rsp-qr-{}-{}", std::process::id(), hex::encode(rsp_crypto::random_bytes::<4>())));
        let dir = base.join("codes");
        let (p, s) = super::write_files(&dir, 12, ac).unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&dir), mode(&p), mode(&s)), (0o700, 0o600, 0o600));
        assert!(p.ends_with("order-12.png") && !p.to_string_lossy().contains("ABCDE"));
        // again: replaced, not written through (a link there is replaced, its target untouched)
        let target = base.join("elsewhere");
        std::fs::write(&target, b"keep").unwrap();
        std::fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink(&target, &p).unwrap();
        super::write_files(&dir, 12, ac).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert!(std::fs::read(&p).unwrap().starts_with(b"\x89PNG"));
        // a directory anyone can write to is refused
        let open = base.join("open");
        std::fs::create_dir_all(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(super::write_files(&open, 1, ac).is_err());
    }
}
