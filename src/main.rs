use std::env;
use std::io;

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}:;,.?";

const WORDLIST: &[&str] = &[
    "awan", "bintang", "cahaya", "daun", "elang", "fajar", "gunung", "hujan",
    "intan", "jalan", "kapal", "langit", "mentari", "nelayan", "ombak", "pantai",
    "qadar", "rimba", "samudra", "tanah", "udara", "villa", "waktu", "yakin",
    "zaman", "angin", "bambu", "cakra", "danau", "emas", "flora", "gerak",
    "hutan", "irama", "jeruk", "kabut", "lampu", "merah", "nusa", "opera",
    "pulau", "rindu", "senja", "teluk", "ujung", "warna", "bunga", "cerah",
    "damai", "embun", "gajah", "hijau", "indah", "jambu", "karya", "lomba",
    "mutiara", "nada", "pohon", "rasa", "satria", "taman", "utara", "zamrud",
];

#[cfg(windows)]
#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(
        h_algorithm: *mut std::ffi::c_void,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

/// Mengisi buffer dengan byte acak kriptografis dari OS CSPRNG.
pub fn fill_csprng(buf: &mut [u8]) -> io::Result<()> {
    #[cfg(windows)]
    {
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x00000002;
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("BCryptGenRandom gagal: {}", status),
            ));
        }
        return Ok(());
    }
    #[cfg(not(windows))]
    {
        use std::fs::File;
        use std::io::Read;
        let mut f = File::open("/dev/urandom")?;
        f.read_exact(buf)
    }
}

fn rand_index(bound: usize) -> io::Result<usize> {
    let mut bytes = [0u8; 8];
    let limit = u64::MAX - (u64::MAX % bound as u64);
    loop {
        fill_csprng(&mut bytes)?;
        let val = u64::from_le_bytes(bytes);
        if val < limit {
            return Ok((val % bound as u64) as usize);
        }
    }
}

pub fn generate_password(length: usize, use_symbols: bool) -> io::Result<(String, f64)> {
    let mut charset = Vec::new();
    charset.extend_from_slice(LOWER);
    charset.extend_from_slice(UPPER);
    charset.extend_from_slice(DIGITS);
    if use_symbols {
        charset.extend_from_slice(SYMBOLS);
    }
    let mut out = String::with_capacity(length);
    for _ in 0..length {
        let idx = rand_index(charset.len())?;
        out.push(charset[idx] as char);
    }
    let entropy = (length as f64) * (charset.len() as f64).log2();
    Ok((out, entropy))
}

pub fn generate_passphrase(words: usize, sep: &str) -> io::Result<(String, f64)> {
    let mut picked = Vec::with_capacity(words);
    for _ in 0..words {
        let idx = rand_index(WORDLIST.len())?;
        picked.push(WORDLIST[idx]);
    }
    let entropy = (words as f64) * (WORDLIST.len() as f64).log2();
    Ok((picked.join(sep), entropy))
}

pub fn strength_label(bits: f64) -> &'static str {
    if bits >= 80.0 {
        "Sangat Kuat"
    } else if bits >= 60.0 {
        "Kuat"
    } else if bits >= 40.0 {
        "Sedang"
    } else {
        "Lemah"
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut mode = "password";
    let mut length: usize = 16;
    let mut symbols = true;
    let mut sep = "-".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "password" | "passphrase" => mode = &args[i],
            "--len" | "-l" => {
                if i + 1 < args.len() {
                    length = args[i + 1].parse().unwrap_or(16).max(1);
                    i += 1;
                }
            }
            "--no-symbols" => symbols = false,
            "--sep" => {
                if i + 1 < args.len() {
                    sep = args[i + 1].clone();
                    i += 1;
                }
            }
            "-h" | "--help" => {
                println!("Penggunaan:");
                println!("  passforge password [--len 16] [--no-symbols]");
                println!("  passforge passphrase [--len 5] [--sep -]");
                return;
            }
            _ => {}
        }
        i += 1;
    }

    let res = if mode == "passphrase" {
        let words = if length == 16 && !args.iter().any(|a| a == "--len" || a == "-l") {
            5
        } else {
            length
        };
        generate_passphrase(words, &sep)
    } else {
        generate_password(length, symbols)
    };

    match res {
        Ok((secret, bits)) => {
            println!("{}", secret);
            eprintln!("Entropi: {:.1} bit ({})", bits, strength_label(bits));
        }
        Err(e) => {
            eprintln!("Error CSPRNG: {}", e);
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_password_with_requested_length_and_entropy() {
        let (pw, bits) = generate_password(20, true).unwrap();
        assert_eq!(pw.len(), 20);
        assert!(bits > 100.0);
        assert_eq!(strength_label(bits), "Sangat Kuat");
    }

    #[test]
    fn generates_passphrase_and_varies() {
        let (p1, bits) = generate_passphrase(6, "-").unwrap();
        let (p2, _) = generate_passphrase(6, "-").unwrap();
        assert_eq!(p1.split('-').count(), 6);
        assert!(bits > 30.0);
        assert_ne!(p1, p2);
    }

    #[test]
    fn password_without_symbols_only_alnum() {
        let (pw, _) = generate_password(32, false).unwrap();
        assert!(pw.chars().all(|c| c.is_ascii_alphanumeric()));
    }
}
