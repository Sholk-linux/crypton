use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"FCRYPT01";
const SALT_LEN: usize = 16;
const PREFIX_LEN: usize = 8;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12; // PREFIX_LEN + 4
const TAG_LEN: usize = 16;
const CHUNK_SIZE: usize = 1024 * 1024; // 1 MiB plaintext per chunk
const ENC_CHUNK_SIZE: usize = CHUNK_SIZE + TAG_LEN;

fn build_nonce(prefix: &[u8; PREFIX_LEN], counter: u32) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..PREFIX_LEN].copy_from_slice(prefix);
    nonce[PREFIX_LEN..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_owned();
    os.push(suffix);
    PathBuf::from(os)
}

pub fn encrypt_file(
    input_path: &Path,
    password: &Zeroizing<String>,
    rewrite: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let intermediate = append_suffix(input_path, ".crypt");

    let mut reader = BufReader::new(File::open(input_path)?);
    let mut writer = BufWriter::new(File::create(&intermediate)?);

    // 1. Generate salt and nonce prefix using a CSPRNG (ThreadRng)
    let mut salt = [0u8; SALT_LEN];
    rand::fill(&mut salt);
    let mut prefix = [0u8; PREFIX_LEN];
    rand::fill(&mut prefix);

    // 2. Derive 256-bit key from password
    let mut key_bytes = [0u8; KEY_LEN];
    Argon2::default().hash_password_into(password.as_bytes(), &salt, &mut key_bytes)?;

    // 3. Write header
    writer.write_all(MAGIC)?;
    writer.write_all(&salt)?;
    writer.write_all(&prefix)?;

    let key = Key::from(key_bytes);
    let cipher = ChaCha20Poly1305::new(&key);
    let mut counter: u32 = 0;
    let mut buf = vec![0u8; CHUNK_SIZE];

    loop {
        let mut read = 0;
        while read < CHUNK_SIZE {
            match reader.read(&mut buf[read..])? {
                0 => break,
                n => read += n,
            }
        }
        let is_last = reader.fill_buf()?.is_empty();
        let aad: &[u8] = if is_last { b"last" } else { b"more" };
        let nonce_bytes = build_nonce(&prefix, counter);
        let nonce = Nonce::from(nonce_bytes);
        let ciphertext = cipher.encrypt(
            &nonce,
            Payload {
                msg: &buf[..read],
                aad,
            },
        )?;
        writer.write_all(&ciphertext)?;
        counter = counter
            .checked_add(1)
            .ok_or_else(|| "Chunk counter overflow".to_string())?;
        if is_last {
            break;
        }
    }

    writer.flush()?;
    drop(writer);
    drop(reader);

    if rewrite {
        // Delete original and use the original name for the ciphertext.
        fs::remove_file(input_path)?;
        fs::rename(&intermediate, input_path)?;
    }

    Ok(())
}

pub fn decrypt_file(
    input_path: &Path,
    password: &Zeroizing<String>,
    rewrite: bool,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let has_crypt_ext = input_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e == "crypt")
        .unwrap_or(false);

    if !has_crypt_ext && !force {
        return Err(
            "File does not have .crypt extension. Use --force (-F) to decrypt anyway.".into(),
        );
    }

    // Final name of the decrypted file.
    // - file.txt.crypt  -> file.txt
    // - file (forced + --rewrite) -> file  (overwrite in place)
    // - file (forced, no rewrite) -> file.decrypted
    let target: PathBuf = if has_crypt_ext {
        input_path.with_extension("")
    } else if rewrite {
        input_path.to_path_buf()
    } else {
        append_suffix(input_path, ".decrypted")
    };

    // Where we actually write. With --rewrite we must not clobber the input
    // while still reading from it, so we use a .tmp file and rename at the end.
    let intermediate: PathBuf = if rewrite {
        append_suffix(input_path, ".tmp")
    } else {
        target.clone()
    };

    let mut reader = BufReader::new(File::open(input_path)?);

    // 1. Read and validate header
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic)?;
    if magic != *MAGIC {
        return Err("Invalid file format: bad magic (not a FCRYPT01 file)".into());
    }

    let mut salt = [0u8; SALT_LEN];
    reader.read_exact(&mut salt)?;
    let mut prefix = [0u8; PREFIX_LEN];
    reader.read_exact(&mut prefix)?;

    // 2. Re-derive key
    let mut key_bytes = [0u8; KEY_LEN];
    Argon2::default().hash_password_into(password.as_bytes(), &salt, &mut key_bytes)?;

    let mut writer = BufWriter::new(File::create(&intermediate)?);
    let key = Key::from(key_bytes);
    let cipher = ChaCha20Poly1305::new(&key);
    let mut counter: u32 = 0;
    let mut buf = vec![0u8; ENC_CHUNK_SIZE];

    loop {
        let mut read = 0;
        while read < ENC_CHUNK_SIZE {
            match reader.read(&mut buf[read..])? {
                0 => break,
                n => read += n,
            }
        }
        if read == 0 {
            return Err(
                "Unexpected end of file: file is truncated or corrupted (no chunks)".into(),
            );
        }
        let is_last = reader.fill_buf()?.is_empty();
        let aad: &[u8] = if is_last { b"last" } else { b"more" };
        let nonce_bytes = build_nonce(&prefix, counter);
        let nonce = Nonce::from(nonce_bytes);
        let plaintext = cipher.decrypt(
            &nonce,
            Payload {
                msg: &buf[..read],
                aad,
            },
        )?;
        writer.write_all(&plaintext)?;
        counter = counter
            .checked_add(1)
            .ok_or_else(|| "Chunk counter overflow".to_string())?;
        if is_last {
            break;
        }
    }

    writer.flush()?;
    drop(writer);
    drop(reader);

    if rewrite {
        // Delete the .crypt file and rename the decrypted result to the
        // original name (without .crypt).
        fs::remove_file(input_path)?;
        fs::rename(&intermediate, &target)?;
    }

    Ok(())
}
