//! Secrets from the terminal or standard input, never from arguments.

use anyhow::{bail, Context, Result};
use std::path::Path;

/// KI and, if given, OPC.
pub type Keys = (zeroize::Zeroizing<String>, Option<zeroize::Zeroizing<String>>);

/// KI and OPC (whitespace separated, OPC optional): from a file, from
/// standard input, or typed at a prompt that does not show them.
pub fn read_keys(file: Option<&Path>) -> Result<Keys> {
    use std::io::{IsTerminal, Read};
    use zeroize::Zeroizing;
    // room for everything read, so the buffer is never reallocated (and left behind)
    let mut buf = Zeroizing::new(String::with_capacity(4200));
    let what = match file {
        Some(f) => {
            let mut h = std::fs::File::open(f).with_context(|| format!("reading {}", f.display()))?;
            h.by_ref().take(4096).read_to_string(&mut buf).with_context(|| format!("reading {}", f.display()))?;
            f.display().to_string()
        }
        None if std::io::stdin().is_terminal() => {
            let ki = read_secret("KI (32 hex digits, not shown): ")?;
            let opc = read_secret("OPC (32 hex digits, not shown; Enter if the template stores the OP): ")?;
            return Ok((ki, Some(opc).filter(|o| !o.is_empty())));
        }
        None => {
            std::io::stdin().lock().take(4096).read_to_string(&mut buf).context("reading KI and OPC from standard input")?;
            "standard input".into()
        }
    };
    let mut it = buf.split_whitespace();
    let ki = it.next().with_context(|| format!("no KI in {what}"))?;
    let opc = it.next();
    if it.next().is_some() {
        bail!("{what} must hold KI and OPC only");
    }
    Ok((Zeroizing::new(ki.to_string()), opc.map(|o| Zeroizing::new(o.to_string()))))
}

/// One line typed at the terminal without echo (a secret); the terminal
/// settings are restored afterwards.
pub fn read_secret(prompt: &str) -> Result<zeroize::Zeroizing<String>> {
    use std::io::{BufRead, Write};
    use zeroize::Zeroizing;
    let fd = libc::STDIN_FILENO;
    // SAFETY: plain termios calls on standard input with a zeroed, then filled, struct
    let mut term: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut term) } != 0 {
        bail!("cannot read the terminal settings: pipe the secret into standard input instead");
    }
    struct Restore(libc::termios);
    impl Drop for Restore {
        fn drop(&mut self) {
            // SAFETY: restores the settings read above
            unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.0) };
        }
    }
    let _restore = Restore(term);
    let mut quiet = term;
    quiet.c_lflag &= !libc::ECHO;
    quiet.c_lflag |= libc::ECHONL;
    // SAFETY: as above
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) } != 0 {
        bail!("cannot turn off the terminal echo: pipe the secret into standard input instead");
    }
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let mut line = Zeroizing::new(String::with_capacity(512));
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(Zeroizing::new(line.trim().to_string()))
}
