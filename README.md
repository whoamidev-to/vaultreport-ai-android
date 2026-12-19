# VaultReport AI Android

Aplikasi Flutter native untuk penggunaan pribadi, dengan application ID
`com.whoamidev.vaultreportai`. Data jurnal, catatan, profil, folder, dan draf
disimpan lokal dalam satu vault terenkripsi AES-256-GCM. Kunci vault dan
verifikasi PIN disimpan melalui Android Keystore menggunakan
`flutter_secure_storage`.

## Pasang

Unduh `app-debug.apk` dari bagian **Releases**, buka file di Android, lalu
izinkan pemasangan dari browser/file manager bila diminta. APK debug
ditandatangani dengan kunci sementara pada runner; APK dari build berikutnya
mungkin tidak dapat dipasang sebagai pembaruan. Ekspor backup `.vault` sebelum
menghapus aplikasi atau memasang ulang.

Saat pertama dibuka, buat PIN 6 digit. Data vault dienkripsi dengan
AES-256-GCM; PIN diverifikasi menggunakan PBKDF2-HMAC-SHA-256 dan salt acak.
Backup `.vault` memakai passphrase terpisah minimal 12 karakter. Simpan file
backup dan passphrase di tempat berbeda. PIN dan passphrase tidak dapat
dipulihkan jika terlupa.

Aplikasi bekerja offline dan tidak mengirim isi vault ke server. Biometrik
dapat diaktifkan dari tab Brankas. Lindungi perangkat dan backup; enkripsi
aplikasi tidak melindungi data dari perangkat yang sudah dibuka dan
dikompromikan.

## Build otomatis dan rilis APK

GitHub Actions menjalankan analisis Flutter dan membangun APK debug pada push
ke `main`. Tag `v*` menerbitkan APK debug-signed pada GitHub Release. Kunci
debug runner tidak tetap; pembaruan antar-build tidak dijamin dapat dipasang
di atas versi lama. Untuk distribusi berkelanjutan, pemilik repository perlu
mengatur signing key Android release di Actions Secrets dan mengubah workflow
agar membangun varian release:

`ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`,
dan `ANDROID_KEY_PASSWORD`.

Jangan pernah memasukkan file keystore atau password ke source repository.

## Fitur dan batasan saat ini

Sudah tersedia: lima tab utama, PIN/biometrik untuk masuk, penyimpanan vault
terenkripsi, CRUD jurnal dan catatan (termasuk checklist/catatan terkunci),
profil PKL, folder, editor draf, sinkronisasi jurnal ke draf, backup/pemulihan
terenkripsi, dan berbagi ringkasan.

OCR/ekstraksi tabel, lampiran foto/video, voice-to-text, pemrosesan AI, dan
ekspor DOCX/PDF belum tersedia. Pemilih dokumen pada halaman laporan saat ini
hanya mengonfirmasi nama berkas; AI Edit dan tombol ekspor memberi status
belum tersedia, bukan menghasilkan dokumen palsu.

Sebelum memasukkan data penting, uji PIN, biometrik, backup, dan pemulihan
pada perangkat Android yang akan digunakan.
