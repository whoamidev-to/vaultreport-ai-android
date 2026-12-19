# VaultReport AI Android

APK install langsung untuk penggunaan pribadi. Aplikasi membungkus UI web
offline dalam Android WebView dan memakai application ID
`com.whoamidev.vaultreportai`.

## Pasang

Unduh `app-debug.apk` dari bagian **Releases**, buka file di Android, lalu
izinkan pemasangan dari browser/file manager bila diminta. Build awal ini
debug-signed untuk dicoba. Kunci debug pada runner tidak tetap, sehingga APK
berikutnya mungkin tidak bisa dipasang sebagai pembaruan. Sebelum uninstall,
ekspor backup `.vault` dan pastikan passphrase tersedia.

Saat pertama dibuka, buat passphrase minimal 12 karakter. Catatan, profil,
jurnal, dan draf laporan disimpan di penyimpanan aplikasi dalam bentuk
AES-256-GCM; kuncinya diturunkan dengan PBKDF2-SHA-256 (310.000 iterasi).
Passphrase tidak dapat dipulihkan. Backup `.vault` berisi ciphertext; simpan
file backup dan passphrase di tempat terpisah dan aman.

Aplikasi tidak meminta izin internet dan tidak mengirim data ke server.
`FLAG_SECURE` digunakan untuk mengurangi tangkapan layar dan pratinjau aplikasi
di Android.

## Build otomatis dan rilis APK

GitHub Actions membangun APK debug pada push ke `main`. Tag `v*` menerbitkan
APK debug-signed pada GitHub Release. Signing key rilis tetap belum
dikonfigurasi karena sesi ini tidak memiliki izin menulis repository secrets.
Untuk pembaruan yang bisa dipasang di atas versi lama, pemilik repository perlu
mengatur secrets berikut di **Settings → Secrets and variables → Actions** dan
mengubah workflow untuk memakai `assembleRelease`:

`ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`,
dan `ANDROID_KEY_PASSWORD`.

Jangan pernah memasukkan file keystore atau password ke source repository.

## Batas prototipe

Ini adalah wrapper Android offline untuk antarmuka web, bukan aplikasi Flutter
native. Biometrik, OCR, AI, dan ekstraksi isi berkas belum diimplementasikan.
Pemilih berkas pada layar scan saat ini hanya membaca nama berkas untuk
pratinjau; lampiran media tidak disimpan di vault. Ekspor laporan tersedia
sebagai dokumen Word kompatibel dan melalui dialog cetak Android.

Sebelum memasukkan data penting, uji pembuatan vault, kunci/buka ulang,
backup/pemulihan, serta pemasangan APK pada perangkat Android yang akan
digunakan.
