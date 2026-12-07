# Buku Tamu Digital SMKN 1 Ciamis

Aplikasi buku tamu dengan Node.js, Express, SQLite, dan panel admin.

## Menjalankan Secara Lokal

```powershell
npm install
npm start
```

Buka `http://localhost:3000`. Akun awal: `admin` dengan password `admin123`. Segera ganti username dan password melalui menu **Pengaturan & Akun** sebelum aplikasi dipublikasikan.

Database lokal dibuat otomatis di `./data/bukutamu.db`. Atur `DB_PATH` untuk memilih lokasi lain. Folder database, `node_modules`, dan file `.env` tidak dimasukkan ke Git.

Data autocomplete kabupaten/kota dibundel secara lokal di `public/data/kabupaten.json` (514 entri). Untuk memperbarui daftar dari dataset MIT [daftar-wilayah-indonesia](https://github.com/jellanarta/daftar-wilayah-indonesia), jalankan `npm run generate:regions`.

## Push ke GitHub

Buat repository kosong di GitHub, lalu jalankan dari root proyek:

```powershell
git init
git add .
git commit -m "Initial buku tamu application"
git branch -M main
git remote add origin https://github.com/USERNAME/REPOSITORY.git
git push -u origin main
```

Ganti `USERNAME/REPOSITORY` dengan alamat repository GitHub. Jangan commit file `.env` atau database lokal.

## Deploy ke Railway

1. Buat project Railway dan deploy dari repository GitHub tersebut.
2. Gunakan root proyek sebagai Root Directory. Railway akan memakai script `npm start` dari `package.json`.
3. Tambahkan Volume pada service Node.js dengan mount path `/app/data`.
4. Tambahkan variables berikut pada service:

   ```text
   NODE_ENV=production
   DB_PATH=/app/data/bukutamu.db
   SESSION_SECRET=<secret acak minimal 32 karakter>
   ADMIN_USERNAME=<username admin awal>
   ADMIN_PASSWORD=<password admin awal minimal 8 karakter>
   ```

   `ADMIN_USERNAME` dan `ADMIN_PASSWORD` hanya dipakai saat tabel `admins` masih kosong. Railway membutuhkan `SESSION_SECRET` agar sesi login HTTPS berfungsi dengan stabil. Gunakan `PORT` yang disediakan Railway secara otomatis.

   Buat secret acak, misalnya dengan `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`.
5. Redeploy setelah volume dan variables disimpan. Railway menyediakan `PORT` secara otomatis.

SQLite menyimpan data pada volume persisten. Pastikan mount path Volume sama persis dengan prefix `DB_PATH`; contoh: mount `/app/data` dan database `/app/data/bukutamu.db`. Gunakan satu replica aplikasi untuk menghindari beberapa proses menulis ke file SQLite yang sama.

Setelah redeploy, log Railway harus menampilkan `SQLite database path: /app/data/bukutamu.db`. Jika log masih menampilkan `./data/bukutamu.db`, artinya `DB_PATH` belum terbaca atau deployment masih menggunakan instance lama.

## Route Utama

- `GET /api/public/init` dan `POST /api/public/guests` untuk formulir tamu publik.
- `POST /api/auth/login`, `POST /api/auth/logout`, dan `GET /api/auth/me` untuk autentikasi sesi.
- Seluruh route `/api/admin/*` dan halaman `/admin.html` memerlukan sesi admin.
- `GET /api/public/departments` dan `GET /api/public/purposes` menyajikan pilihan aktif untuk form publik.