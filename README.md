# passforge

Pembuat password dan passphrase acak menggunakan **RNG kriptografis OS** (`BCryptGenRandom` di Windows, `/dev/urandom` di Unix) tanpa dependensi eksternal.

## Fitur
- Generator **password** dengan pengaturan panjang dan opsi `--no-symbols`.
- Generator **passphrase** kata bahasa Indonesia dengan separator kustom.
- Estimasi **entropi** (dalam bit) dan label kekuatan password.

## Cara Instal
Pastikan Rust (Cargo) sudah terpasang.

```bash
cd 12-passforge
cargo build --release
```

## Contoh Pakai
```bash
cargo run -- password --len 20
cargo run -- password --len 16 --no-symbols
cargo run -- passphrase --len 5 --sep "-"
```

Menjalankan unit test:
```bash
cargo test
```
