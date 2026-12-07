const fs = require('node:fs');
const path = require('node:path');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');

const databasePath = path.resolve(process.env.DB_PATH || './data/bukutamu.db');
fs.mkdirSync(path.dirname(databasePath), { recursive: true });
console.log(`SQLite database path: ${databasePath}`);

const db = new Database(databasePath);
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    nama_lengkap TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'super_admin',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS departments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nama_bagian TEXT NOT NULL UNIQUE,
    nama_pejabat TEXT NOT NULL DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 1
  );

  CREATE TABLE IF NOT EXISTS purposes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nama_keperluan TEXT NOT NULL COLLATE NOCASE UNIQUE,
    is_active INTEGER NOT NULL DEFAULT 1
  );

  CREATE TABLE IF NOT EXISTS guests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nik TEXT NOT NULL,
    nama_lengkap TEXT NOT NULL,
    no_hp TEXT NOT NULL,
    email TEXT,
    instansi TEXT,
    kota_instansi TEXT NOT NULL,
    bagian_tujuan TEXT NOT NULL,
    keperluan TEXT NOT NULL,
    foto_base64 TEXT NOT NULL,
    ttd_base64 TEXT NOT NULL,
    jenis_tamu TEXT NOT NULL DEFAULT 'Tamu Umum/Dinas',
    jumlah_orang INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'Berkunjung',
    waktu_masuk TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    waktu_keluar TEXT
  );

  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id INTEGER,
    admin_username TEXT,
    aksi TEXT NOT NULL,
    detail TEXT,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at);
  CREATE INDEX IF NOT EXISTS idx_audit_logs_admin_username ON audit_logs(admin_username);
  CREATE INDEX IF NOT EXISTS idx_guests_nik ON guests(nik);
  CREATE INDEX IF NOT EXISTS idx_guests_waktu_masuk ON guests(waktu_masuk);
  CREATE INDEX IF NOT EXISTS idx_guests_nik_waktu ON guests(nik, waktu_masuk);
`);

const adminColumns = new Set(db.prepare('PRAGMA table_info(admins)').all().map(({ name }) => name));
if (!adminColumns.has('role')) {
  db.exec("ALTER TABLE admins ADD COLUMN role TEXT NOT NULL DEFAULT 'super_admin'");
}
db.prepare("UPDATE admins SET role = 'super_admin' WHERE role IS NULL OR role = ''").run();

const guestColumns = new Set(db.prepare('PRAGMA table_info(guests)').all().map(({ name }) => name));
if (!guestColumns.has('jenis_tamu')) {
  db.exec("ALTER TABLE guests ADD COLUMN jenis_tamu TEXT NOT NULL DEFAULT 'Tamu Umum/Dinas'");
}
if (!guestColumns.has('jumlah_orang')) {
  db.exec('ALTER TABLE guests ADD COLUMN jumlah_orang INTEGER NOT NULL DEFAULT 1');
}

const departmentColumns = new Set(
  db.prepare('PRAGMA table_info(departments)').all().map(({ name }) => name)
);
if (!departmentColumns.has('nama_pejabat')) {
  db.exec("ALTER TABLE departments ADD COLUMN nama_pejabat TEXT NOT NULL DEFAULT ''");
}

const hasUniqueDepartmentName = db.pragma('index_list(departments)').some((index) => {
  if (!index.unique) return false;
  const indexName = index.name.replaceAll('"', '""');
  const columns = db.pragma(`index_info("${indexName}")`);
  return columns.length === 1 && columns[0].name === 'nama_bagian';
});
if (hasUniqueDepartmentName) {
  db.transaction(() => {
    db.exec(`
      CREATE TABLE departments_migration (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        nama_bagian TEXT NOT NULL,
        nama_pejabat TEXT NOT NULL DEFAULT '',
        is_active INTEGER NOT NULL DEFAULT 1
      );
      INSERT INTO departments_migration (id, nama_bagian, nama_pejabat, is_active)
      SELECT id, nama_bagian, nama_pejabat, is_active FROM departments;
      DROP TABLE departments;
      ALTER TABLE departments_migration RENAME TO departments;
    `);
  })();
}

const adminCount = db.prepare('SELECT COUNT(*) AS count FROM admins').get().count;
if (adminCount === 0) {
  const adminUsername = (process.env.ADMIN_USERNAME || 'admin').trim();
  const adminPassword = process.env.ADMIN_PASSWORD || 'admin123';
  db.prepare(`
    INSERT INTO admins (username, password_hash, nama_lengkap, role)
    VALUES (?, ?, ?, ?)
  `).run(adminUsername, bcrypt.hashSync(adminPassword, 10), 'Administrator', 'super_admin');
} else {
  db.prepare("UPDATE admins SET role = 'super_admin' WHERE username = 'admin'").run();
}

const departments = [
  'Kepala Sekolah',
  'Tata Usaha (TU)',
  'Wakasek Kurikulum',
  'Wakasek Kesiswaan',
  'Wakasek Humas',
  'Wakasek Sarpras',
  'Bimbingan Konseling (BK)'
];
const migrateDepartmentName = db.prepare(`
  UPDATE departments SET nama_bagian = ?
  WHERE nama_bagian = ?
    AND NOT EXISTS (SELECT 1 FROM departments WHERE nama_bagian = ?)
`);
migrateDepartmentName.run('Tata Usaha (TU)', 'Tata Usaha', 'Tata Usaha (TU)');
migrateDepartmentName.run('Bimbingan Konseling (BK)', 'BK', 'Bimbingan Konseling (BK)');
const findSeedDepartment = db.prepare('SELECT 1 FROM departments WHERE lower(nama_bagian) = lower(?) LIMIT 1');
const insertDepartment = db.prepare('INSERT INTO departments (nama_bagian) VALUES (?)');
const seedDepartments = db.transaction(() => {
  for (const department of departments) {
    if (!findSeedDepartment.get(department)) insertDepartment.run(department);
  }
});
seedDepartments();

const purposes = [
  'Koordinasi/Konsultasi',
  'Rapat',
  'Menyerahkan Surat/Berkas',
  'Legalisir',
  'Audiensi',
  'Pengambilan Dokumen',
  'Permohonan Izin',
  'Sosialisasi',
  'Pembinaan',
  'Monitoring/Evaluasi',
  'Pelaporan',
  'Pengaduan',
  'Kunjungan Kerja',
  'Tanda Tangan Dokumen',
  'Verifikasi Data',
  'Permohonan Rekomendasi',
  'Asistensi',
  'Pendataan',
  'Kerjasama/MoU',
  'Undangan/Acara Resmi'
];
const insertPurpose = db.prepare(
  'INSERT OR IGNORE INTO purposes (nama_keperluan) VALUES (?)'
);
const seedPurposes = db.transaction(() => {
  for (const purpose of purposes) insertPurpose.run(purpose);
});
seedPurposes();

const insertSetting = db.prepare(
  'INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)'
);
insertSetting.run('nama_instansi', 'SMKN 1 Ciamis');
insertSetting.run('jam_layanan', 'Senin–Jumat, 07.00–15.30 WIB');
insertSetting.run('jam_kerja_aktif', '1');
insertSetting.run('jam_buka', '07:00');
insertSetting.run('jam_tutup', '15:30');
insertSetting.run('hari_kerja', '1,2,3,4,5');
insertSetting.run('pesan_luar_jam_kerja', 'Pengisian buku tamu digital hanya dilayani pada jam kerja (Senin–Jumat, 07.00–15.30 WIB). Silakan kembali pada jam operasional.');
db.prepare('UPDATE settings SET value = ? WHERE key = ? AND value = ?').run(
  'Senin–Jumat, 07.00–15.30 WIB',
  'jam_layanan',
  'Senin-Jumat, 07.00-15.30 WIB'
);
db.prepare('UPDATE settings SET value = ? WHERE key = ? AND value = ?').run(
  'Pengisian buku tamu digital hanya dilayani pada jam kerja (Senin–Jumat, 07.00–15.30 WIB). Silakan kembali pada jam operasional.',
  'pesan_luar_jam_kerja',
  'Pengisian buku tamu digital hanya dilayani pada jam kerja (Senin-Jumat, 07.00-15.30 WIB). Silakan kembali pada jam operasional.'
);

module.exports = db;