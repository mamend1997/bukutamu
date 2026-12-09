require('dotenv').config();

const express = require('express');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const session = require('express-session');
const SqliteStore = require('better-sqlite3-session-store')(session);
const bcrypt = require('bcryptjs');
const multer = require('multer');
const crypto = require('node:crypto');
const db = require('./database');

const app = express();
const port = Number(process.env.PORT) || 3000;
const isProduction = process.env.NODE_ENV === 'production';
const uploadDatabase = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 100 * 1024 * 1024, files: 1 }
});

const sessionSecret = process.env.SESSION_SECRET || (
  isProduction
    ? crypto.randomBytes(32).toString('hex')
    : 'development-secret-change-before-deploy'
);
if (isProduction && !process.env.SESSION_SECRET) {
  console.warn('PERINGATAN: SESSION_SECRET belum disetel. Menggunakan secret sementara; setel variable untuk mempertahankan sesi antar-redeploy.');
}

if (isProduction) app.set('trust proxy', 1);

app.use(express.json({ limit: '4mb' }));
app.use(session({
  store: new SqliteStore({
    client: db,
    expired: { clear: true, intervalMs: 15 * 60 * 1000 }
  }),
  name: 'bukutamu.sid',
  secret: sessionSecret,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: isProduction,
    maxAge: 8 * 60 * 60 * 1000
  }
}));

function requireAuth(req, res, next) {
  if (!req.session.adminId) return res.status(401).json({ error: 'Silakan masuk terlebih dahulu.' });
  const admin = db.prepare('SELECT id, username, nama_lengkap, role FROM admins WHERE id = ?').get(req.session.adminId);
  if (!admin) return res.status(401).json({ error: 'Sesi administrator tidak lagi valid.' });
  req.admin = admin;
  next();
}

function requireSuperAdmin(req, res, next) {
  if (req.admin?.role !== 'super_admin') {
    return res.status(403).json({ error: 'Akses ini hanya tersedia untuk Super Admin.' });
  }
  next();
}

function logAudit(req, aksi, detail) {
  const admin = req.admin || req.session?.admin || {};
  db.prepare(`
    INSERT INTO audit_logs (admin_id, admin_username, aksi, detail)
    VALUES (?, ?, ?, ?)
  `).run(admin.id || req.session?.adminId || null, admin.username || null, aksi, detail || '');
}

function requireAdminPage(req, res, next) {
  if (!req.session.adminId) return res.redirect('/login');
  next();
}

function jakartaDate(date = new Date()) {
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Jakarta',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit'
  }).formatToParts(date);
  const values = Object.fromEntries(parts.map(({ type, value }) => [type, value]));
  return `${values.year}-${values.month}-${values.day}`;
}

function dateOffset(dateString, days) {
  const date = new Date(`${dateString}T00:00:00.000Z`);
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

function cekStatusJamKerja(settings, now = new Date()) {
  if (settings.jam_kerja_aktif === '0') return { buka: true };

  const dayNames = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };
  const timeParts = new Intl.DateTimeFormat('en-US', {
    timeZone: 'Asia/Jakarta',
    weekday: 'short',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23'
  }).formatToParts(now);
  const parts = Object.fromEntries(timeParts.map(({ type, value }) => [type, value]));
  const workDays = String(settings.hari_kerja ?? '1,2,3,4,5')
    .split(',').filter((day) => day.trim() !== '')
    .map(Number).filter((day) => Number.isInteger(day) && day >= 0 && day <= 6);
  const toMinutes = (value) => {
    const match = String(value || '').match(/^([01]\d|2[0-3]):([0-5]\d)$/);
    return match ? Number(match[1]) * 60 + Number(match[2]) : null;
  };
  const openMinutes = toMinutes(settings.jam_buka || '07:00');
  const closeMinutes = toMinutes(settings.jam_tutup || '15:30');
  const currentMinutes = Number(parts.hour) * 60 + Number(parts.minute);
  const today = dayNames[parts.weekday];
  const isOpen = workDays.includes(today)
    && openMinutes !== null
    && closeMinutes !== null
    && openMinutes < closeMinutes
    && currentMinutes >= openMinutes
    && currentMinutes < closeMinutes;

  return isOpen
    ? { buka: true }
    : {
        buka: false,
          pesan: settings.pesan_luar_jam_kerja || 'Pengisian buku tamu digital hanya dilayani pada jam kerja (Senin–Jumat, 07.00–15.30 WIB). Silakan kembali pada jam operasional.'
      };
}

function adminSettings() {
  return Object.fromEntries(
    db.prepare('SELECT key, value FROM settings').all().map(({ key, value }) => [key, value])
  );
}

const loginAttemptsByIdentity = new Map();
const loginAttemptsByIp = new Map();
const loginAttemptTtlMs = 24 * 60 * 60 * 1000;
const maxTrackedLoginKeys = 20000;
const dummyPasswordHash = bcrypt.hashSync('invalid-login-comparison', 10);

function pruneLoginAttempts(now = Date.now()) {
  for (const attempts of [loginAttemptsByIdentity, loginAttemptsByIp]) {
    for (const [key, record] of attempts) {
      if (record.lockedUntil <= now && now - record.lastFailedAt > loginAttemptTtlMs) {
        attempts.delete(key);
      }
    }
    if (attempts.size > maxTrackedLoginKeys) {
      const oldest = [...attempts.entries()]
        .sort((left, right) => left[1].lastFailedAt - right[1].lastFailedAt)
        .slice(0, attempts.size - maxTrackedLoginKeys);
      for (const [key] of oldest) attempts.delete(key);
    }
  }
}

const loginAttemptCleanupTimer = setInterval(pruneLoginAttempts, 15 * 60 * 1000);
loginAttemptCleanupTimer.unref?.();

function loginAttemptRecord(attempts, key, now) {
  let record = attempts.get(key);
  if (record && record.lockedUntil <= now && now - record.lastFailedAt > loginAttemptTtlMs) {
    attempts.delete(key);
    record = null;
  }
  if (!record) {
    record = { failCount: 0, lastFailedAt: 0, lockedUntil: 0 };
    attempts.set(key, record);
  }
  return record;
}

function loginDelaySeconds(failCount) {
  if (failCount < 3) return 0;
  if (failCount === 3) return 3;
  if (failCount === 4) return 10;
  if (failCount === 5) return 30;
  if (failCount < 8) return 60;
  return 300;
}

function sendLoginRateLimit(res, retryAfterSeconds, failCount) {
  res.set('Retry-After', String(retryAfterSeconds));
  return res.status(429).json({
    message: 'Terlalu banyak percobaan gagal.',
    retryAfterSeconds,
    remainingAttempts: Math.max(0, 5 - failCount)
  });
}

app.post('/api/auth/login', async (req, res) => {
  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  const identityKey = `${ip}:${username.toLowerCase().slice(0, 128)}`;
  const now = Date.now();
  const identityAttempts = loginAttemptRecord(loginAttemptsByIdentity, identityKey, now);
  const ipAttempts = loginAttemptRecord(loginAttemptsByIp, ip, now);
  const currentFailCount = Math.max(identityAttempts.failCount, ipAttempts.failCount);
  const lockedUntil = Math.max(identityAttempts.lockedUntil, ipAttempts.lockedUntil);

  if (lockedUntil > now) {
    return sendLoginRateLimit(res, Math.ceil((lockedUntil - now) / 1000), currentFailCount);
  }

  const credentialsWithinLimits = username.length <= 128 && password.length <= 1024;
  const admin = credentialsWithinLimits
    ? db.prepare('SELECT id, username, password_hash, nama_lengkap, role FROM admins WHERE username = ?').get(username)
    : null;
  const passwordMatches = await bcrypt.compare(password.slice(0, 1024), admin?.password_hash || dummyPasswordHash);

  if (!admin || !passwordMatches) {
    identityAttempts.failCount += 1;
    identityAttempts.lastFailedAt = now;
    ipAttempts.failCount += 1;
    ipAttempts.lastFailedAt = now;

    const failCount = Math.max(identityAttempts.failCount, ipAttempts.failCount);
    const delaySeconds = loginDelaySeconds(failCount);
    if (delaySeconds > 0) {
      const lockUntil = now + delaySeconds * 1000;
      identityAttempts.lockedUntil = lockUntil;
      ipAttempts.lockedUntil = lockUntil;
      pruneLoginAttempts(now);
      return sendLoginRateLimit(res, delaySeconds, failCount);
    }

    pruneLoginAttempts(now);
    return res.status(401).json({
      message: 'Username atau kata sandi salah',
      error: 'Username atau kata sandi salah',
      remainingAttempts: Math.max(0, 5 - failCount)
    });
  }

  loginAttemptsByIdentity.delete(identityKey);
  loginAttemptsByIp.delete(ip);

  req.session.regenerate((error) => {
    if (error) return res.status(500).json({ error: 'Sesi tidak dapat dibuat.' });
    req.session.adminId = admin.id;
    req.session.admin = {
      id: admin.id,
      username: admin.username,
      nama_lengkap: admin.nama_lengkap,
      role: admin.role
    };
    logAudit(req, 'login', 'Admin berhasil masuk.');
    req.session.save((saveError) => {
      if (saveError) return res.status(500).json({ error: 'Sesi tidak dapat disimpan.' });
      res.json({ admin: req.session.admin });
    });
  });
});

app.post('/api/auth/logout', (req, res) => {
  if (req.session.adminId) logAudit(req, 'logout', 'Admin keluar dari sesi.');
  req.session.destroy((error) => {
    if (error) return res.status(500).json({ error: 'Sesi tidak dapat diakhiri.' });
    res.clearCookie('bukutamu.sid', { httpOnly: true, sameSite: 'lax', secure: isProduction });
    res.json({ message: 'Anda telah keluar.' });
  });
});

app.get('/api/auth/me', (req, res) => {
  if (!req.session.adminId) return res.status(401).json({ authenticated: false });
  const admin = db.prepare(
    'SELECT id, username, nama_lengkap, role FROM admins WHERE id = ?'
  ).get(req.session.adminId);
  if (!admin) return res.status(401).json({ authenticated: false });
  res.json({ authenticated: true, admin });
});

function serveLoginPage(req, res) {
  const admin = req.session.adminId
    ? db.prepare('SELECT id FROM admins WHERE id = ?').get(req.session.adminId)
    : null;
  if (admin) return res.redirect('/admin');
  res.sendFile(path.join(__dirname, 'public', 'login.html'));
}

app.get(['/login', '/login.html'], serveLoginPage);

app.get(['/admin', '/admin.html'], requireAdminPage, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

app.use('/api/admin', requireAuth);

app.get('/api/admin/dashboard', (req, res) => {
  const today = jakartaDate();
  const weekday = new Date(`${today}T00:00:00.000Z`).getUTCDay();
  const weekStart = dateOffset(today, -((weekday + 6) % 7));
  const monthStart = `${today.slice(0, 7)}-01`;
  const sumPeople = (where = '', params = []) => {
    const row = db.prepare(`SELECT COALESCE(SUM(COALESCE(jumlah_orang, 1)), 0) AS total FROM guests${where}`).get(...params);
    return row.total;
  };
  const stats = {
    today: db.prepare("SELECT COUNT(*) AS count FROM guests WHERE date(waktu_masuk, '+7 hours') = ?").get(today).count,
    todayPeople: sumPeople(" WHERE date(waktu_masuk, '+7 hours') = ?", [today]),
    week: db.prepare("SELECT COUNT(*) AS count FROM guests WHERE date(waktu_masuk, '+7 hours') BETWEEN ? AND ?").get(weekStart, today).count,
    weekPeople: sumPeople(" WHERE date(waktu_masuk, '+7 hours') BETWEEN ? AND ?", [weekStart, today]),
    month: db.prepare("SELECT COUNT(*) AS count FROM guests WHERE date(waktu_masuk, '+7 hours') BETWEEN ? AND ?").get(monthStart, today).count,
    monthPeople: sumPeople(" WHERE date(waktu_masuk, '+7 hours') BETWEEN ? AND ?", [monthStart, today]),
    total: db.prepare('SELECT COUNT(*) AS count FROM guests').get().count,
    totalPeople: sumPeople()
  };

  const chartStart = dateOffset(today, -6);
  const chartRows = db.prepare(`
    SELECT date(waktu_masuk, '+7 hours') AS visit_date, COUNT(*) AS count
    FROM guests WHERE date(waktu_masuk, '+7 hours') BETWEEN ? AND ? GROUP BY visit_date
  `).all(chartStart, today);
  const chartCounts = new Map(chartRows.map(({ visit_date, count }) => [visit_date, count]));
  const labels = Array.from({ length: 7 }, (_, index) => dateOffset(chartStart, index));
  const topDepartments = db.prepare(`
    SELECT bagian_tujuan AS label, SUM(COALESCE(jumlah_orang, 1)) AS value
    FROM guests WHERE bagian_tujuan != '' GROUP BY bagian_tujuan
    ORDER BY value DESC, bagian_tujuan ASC LIMIT 5
  `).all();
  const topCities = db.prepare(`
    SELECT kota_instansi AS label, SUM(COALESCE(jumlah_orang, 1)) AS value
    FROM guests WHERE kota_instansi != '' GROUP BY kota_instansi
    ORDER BY value DESC, kota_instansi ASC LIMIT 5
  `).all();
  const hourRows = db.prepare(`
    SELECT CAST(strftime('%H', datetime(waktu_masuk, '+7 hours')) AS INTEGER) AS hour,
           SUM(COALESCE(jumlah_orang, 1)) AS value
    FROM guests
    WHERE datetime(waktu_masuk, '+7 hours') >= datetime('now', '-30 day')
    GROUP BY hour
  `).all();
  const hourMap = new Map(hourRows.map(({ hour, value }) => [hour, value]));
  const busyHours = Array.from({ length: 10 }, (_, index) => {
    const hour = index + 7;
    return { label: `${String(hour).padStart(2, '0')}:00`, value: hourMap.get(hour) || 0 };
  });
  const recent = db.prepare(`
    SELECT id, nik, nama_lengkap, instansi, bagian_tujuan, jenis_tamu, jumlah_orang, status, waktu_masuk, waktu_keluar
    FROM guests WHERE date(waktu_masuk, '+7 hours') = ?
    ORDER BY datetime(waktu_masuk) DESC, id DESC LIMIT 5
  `).all(today);

  res.json({
    stats,
    chart: { labels, values: labels.map((label) => chartCounts.get(label) || 0) },
    topDepartments,
    topCities,
    busyHours,
    recent
  });
});

app.get('/api/admin/guests', (req, res) => {
  const clauses = [];
  const params = {};
  const query = typeof req.query.q === 'string' ? req.query.q.trim() : '';
  const from = typeof req.query.from === 'string' ? req.query.from : '';
  const to = typeof req.query.to === 'string' ? req.query.to : '';
  const department = typeof req.query.department === 'string' ? req.query.department : '';
  const guestType = typeof req.query.jenis_tamu === 'string' ? req.query.jenis_tamu : '';
  const status = typeof req.query.status === 'string' ? req.query.status : '';

  if (query) {
    clauses.push('(nama_lengkap LIKE @query OR nik LIKE @query OR instansi LIKE @query)');
    params.query = `%${query}%`;
  }
  if (from) {
    clauses.push("date(waktu_masuk, '+7 hours') >= @from");
    params.from = from;
  }
  if (to) {
    clauses.push("date(waktu_masuk, '+7 hours') <= @to");
    params.to = to;
  }
  if (department) {
    clauses.push('bagian_tujuan LIKE @department');
    params.department = `%${department}%`;
  }
  if (guestType) {
    clauses.push('jenis_tamu = @guestType');
    params.guestType = guestType;
  }
  if (status === 'Berkunjung' || status === 'Selesai') {
    clauses.push('status = @status');
    params.status = status;
  }

  const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  const guests = db.prepare(`
    SELECT id, nik, nama_lengkap, no_hp, email, instansi, kota_instansi,
      bagian_tujuan, keperluan, jenis_tamu, jumlah_orang, status, waktu_masuk, waktu_keluar
    FROM guests ${where}
    ORDER BY datetime(waktu_masuk) DESC, id DESC
  `).all(params);
  res.json({ guests });
});

app.get('/api/admin/guests/:id', (req, res) => {
  const guest = db.prepare('SELECT * FROM guests WHERE id = ?').get(req.params.id);
  if (!guest) return res.status(404).json({ error: 'Data tamu tidak ditemukan.' });
  res.json({ guest });
});

app.patch('/api/admin/guests/:id/checkout', (req, res) => {
  const guest = db.prepare('SELECT nama_lengkap FROM guests WHERE id = ?').get(req.params.id);
  const result = db.prepare(`
    UPDATE guests SET status = 'Selesai', waktu_keluar = CURRENT_TIMESTAMP
    WHERE id = ? AND status != 'Selesai'
  `).run(req.params.id);
  if (result.changes === 0) {
    const guest = db.prepare('SELECT status FROM guests WHERE id = ?').get(req.params.id);
    if (!guest) return res.status(404).json({ error: 'Data tamu tidak ditemukan.' });
    return res.status(409).json({ error: 'Tamu sudah check-out.' });
  }
  logAudit(req, 'guest_checkout', `Check-out tamu ${guest?.nama_lengkap || req.params.id}.`);
  res.json({ message: 'Tamu berhasil check-out.' });
});

app.post('/api/admin/guests/bulk-delete', requireAuth, requireSuperAdmin, (req, res) => {
  const ids = Array.isArray(req.body?.ids) ? req.body.ids : [];
  if (!ids.length) return res.status(400).json({ error: 'Daftar ID tamu tidak boleh kosong.' });
  if (ids.length > 500) return res.status(400).json({ error: 'Jumlah data yang dihapus terlalu banyak.' });

  const normalizedIds = ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0);
  if (normalizedIds.length !== ids.length || new Set(normalizedIds).size !== normalizedIds.length) {
    return res.status(400).json({ error: 'ID tamu harus berupa bilangan bulat positif dan tidak boleh duplikat.' });
  }

  const placeholders = normalizedIds.map(() => '?').join(',');
  const selectedGuests = db.prepare(`SELECT id, nama_lengkap FROM guests WHERE id IN (${placeholders})`).all(normalizedIds);
  const deleteGuests = db.prepare(`DELETE FROM guests WHERE id IN (${placeholders})`);

  let deleted = 0;
  try {
    const transaction = db.transaction(() => deleteGuests.run(normalizedIds).changes);
    deleted = transaction();
  } catch (error) {
    console.error('Gagal menghapus tamu massal:', error);
    return res.status(500).json({ error: 'Data tamu gagal dihapus massal.' });
  }

  const notFound = normalizedIds.length - selectedGuests.length;
  logAudit(req, 'guest_bulk_delete', `Menghapus ${deleted} data tamu massal: ${selectedGuests.map((guest) => guest.nama_lengkap).filter(Boolean).join(', ') || normalizedIds.join(', ')}.`);
  res.json({ deleted, notFound, message: `${deleted} data tamu berhasil dihapus.` });
});

app.delete('/api/admin/guests/:id', requireSuperAdmin, (req, res) => {
  const guest = db.prepare('SELECT nama_lengkap FROM guests WHERE id = ?').get(req.params.id);
  const result = db.prepare('DELETE FROM guests WHERE id = ?').run(req.params.id);
  if (result.changes === 0) return res.status(404).json({ error: 'Data tamu tidak ditemukan.' });
  logAudit(req, 'guest_delete', `Menghapus data tamu ${guest?.nama_lengkap || req.params.id}.`);
  res.json({ message: 'Data tamu berhasil dihapus.' });
});

app.get('/api/admin/departments', (req, res) => {
  const departments = db.prepare(
    'SELECT id, nama_bagian, nama_pejabat, is_active FROM departments ORDER BY id'
  ).all();
  res.json({ departments });
});

app.post('/api/admin/departments', requireSuperAdmin, (req, res) => {
  const name = typeof req.body?.nama_bagian === 'string' ? req.body.nama_bagian.trim() : '';
  const official = typeof req.body?.nama_pejabat === 'string' ? req.body.nama_pejabat.trim() : '';
  if (!name) return res.status(400).json({ error: 'Nama bagian wajib diisi.' });
  const result = db.prepare(
    'INSERT INTO departments (nama_bagian, nama_pejabat) VALUES (?, ?)'
  ).run(name, official);
  logAudit(req, 'department_create', `Menambahkan ${name}${official ? ` — ${official}` : ''}.`);
  res.status(201).json({ id: result.lastInsertRowid, nama_bagian: name, nama_pejabat: official, is_active: 1 });
});

app.put('/api/admin/departments/:id', requireSuperAdmin, (req, res) => {
  const name = typeof req.body?.nama_bagian === 'string' ? req.body.nama_bagian.trim() : '';
  const official = typeof req.body?.nama_pejabat === 'string' ? req.body.nama_pejabat.trim() : '';
  if (!name) return res.status(400).json({ error: 'Nama bagian wajib diisi.' });
  const previous = db.prepare('SELECT nama_bagian FROM departments WHERE id = ?').get(req.params.id);
  const result = db.prepare(
    'UPDATE departments SET nama_bagian = ?, nama_pejabat = ? WHERE id = ?'
  ).run(name, official, req.params.id);
  if (result.changes === 0) return res.status(404).json({ error: 'Bagian tidak ditemukan.' });
  logAudit(req, 'department_update', `Memperbarui ${previous?.nama_bagian || req.params.id} menjadi ${name}${official ? ` — ${official}` : ''}.`);
  res.json({ message: 'Nama bagian diperbarui.' });
});

app.patch('/api/admin/departments/:id/active', requireSuperAdmin, (req, res) => {
  const isActive = Number(Boolean(req.body?.is_active));
  const department = db.prepare('SELECT nama_bagian FROM departments WHERE id = ?').get(req.params.id);
  const result = db.prepare('UPDATE departments SET is_active = ? WHERE id = ?').run(isActive, req.params.id);
  if (result.changes === 0) return res.status(404).json({ error: 'Bagian tidak ditemukan.' });
  logAudit(req, 'department_status', `${department?.nama_bagian || req.params.id}: ${isActive ? 'aktif' : 'nonaktif'}.`);
  res.json({ is_active: isActive });
});

app.delete('/api/admin/departments/:id', requireSuperAdmin, (req, res) => {
  const department = db.prepare('SELECT nama_bagian FROM departments WHERE id = ?').get(req.params.id);
  const result = db.prepare('DELETE FROM departments WHERE id = ?').run(req.params.id);
  if (result.changes === 0) return res.status(404).json({ error: 'Bagian tidak ditemukan.' });
  logAudit(req, 'department_delete', `Menghapus bagian ${department?.nama_bagian || req.params.id}.`);
  res.json({ message: 'Bagian berhasil dihapus.' });
});

app.post('/api/admin/departments/bulk-delete', requireSuperAdmin, (req, res) => {
  const rawIds = req.body?.ids;
  if (!Array.isArray(rawIds) || rawIds.length === 0 || rawIds.length > 2000) {
    return res.status(400).json({ error: 'Pilih antara 1 sampai 2.000 bagian untuk dihapus.' });
  }
  const ids = [...new Set(rawIds.map(Number))];
  if (ids.some((id) => !Number.isSafeInteger(id) || id < 1)) {
    return res.status(400).json({ error: 'Daftar ID bagian tidak valid.' });
  }

  const deleteSelected = db.transaction((departmentIds) => {
    const findDepartment = db.prepare('SELECT id, nama_bagian FROM departments WHERE id = ?');
    const deleteDepartment = db.prepare('DELETE FROM departments WHERE id = ?');
    const deleted = [];
    for (const id of departmentIds) {
      const department = findDepartment.get(id);
      if (!department) continue;
      deleteDepartment.run(id);
      deleted.push(department.nama_bagian);
    }
    const notFound = departmentIds.length - deleted.length;
    logAudit(req, 'department_bulk_delete', `Menghapus ${deleted.length} bagian: ${deleted.join(', ') || 'tidak ada'}; ${notFound} ID tidak ditemukan.`);
    return { deleted: deleted.length, notFound };
  });

  res.json(deleteSelected(ids));
});

app.post('/api/admin/departments/import', requireSuperAdmin, (req, res) => {
  const rows = req.body?.rows;
  if (!Array.isArray(rows) || rows.length > 2000) {
    return res.status(400).json({ error: 'Data import tidak valid atau melebihi 2.000 baris.' });
  }

  const insertDepartment = db.prepare(`
    INSERT INTO departments (nama_bagian, nama_pejabat, is_active)
    VALUES (?, ?, COALESCE(?, 1))
  `);

  const importRows = db.transaction((items) => {
    let added = 0;
    let skipped = 0;

    for (const row of items) {
      const name = typeof row?.nama_bagian === 'string' ? row.nama_bagian.trim() : '';
      if (!name) {
        skipped += 1;
        continue;
      }

      const official = typeof row.nama_pejabat === 'string' ? row.nama_pejabat.trim() : '';
      let isActive = null;
      if (row.is_active === true || row.is_active === 1) isActive = 1;
      else if (row.is_active === false || row.is_active === 0) isActive = 0;
      else if (row.is_active !== undefined && row.is_active !== null && row.is_active !== '') {
        skipped += 1;
        continue;
      }

      insertDepartment.run(name, official, isActive);
      added += 1;
    }

    return { added, updated: 0, skipped };
  });

  const result = importRows(rows);
  logAudit(req, 'department_import', `Import bagian: ${result.added} ditambahkan, ${result.updated} diperbarui, ${result.skipped} dilewati.`);
  res.json({ ...result, total: rows.length, totalRows: rows.length });
});

app.get('/api/admin/purposes', (req, res) => {
  const purposes = db.prepare(
    'SELECT id, nama_keperluan, is_active FROM purposes ORDER BY nama_keperluan COLLATE NOCASE'
  ).all();
  res.json({ purposes });
});

app.post('/api/admin/purposes', requireSuperAdmin, (req, res) => {
  const name = typeof req.body?.nama_keperluan === 'string' ? req.body.nama_keperluan.trim() : '';
  if (!name) return res.status(400).json({ error: 'Nama keperluan wajib diisi.' });
  try {
    const result = db.prepare('INSERT INTO purposes (nama_keperluan) VALUES (?)').run(name);
    logAudit(req, 'purpose_create', `Menambahkan keperluan ${name}.`);
    res.status(201).json({ id: result.lastInsertRowid, nama_keperluan: name, is_active: 1 });
  } catch (error) {
    if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') return res.status(409).json({ error: 'Keperluan tersebut sudah ada.' });
    throw error;
  }
});

app.put('/api/admin/purposes/:id', requireSuperAdmin, (req, res) => {
  const name = typeof req.body?.nama_keperluan === 'string' ? req.body.nama_keperluan.trim() : '';
  if (!name) return res.status(400).json({ error: 'Nama keperluan wajib diisi.' });
  try {
    const previous = db.prepare('SELECT nama_keperluan FROM purposes WHERE id = ?').get(req.params.id);
    const result = db.prepare('UPDATE purposes SET nama_keperluan = ? WHERE id = ?').run(name, req.params.id);
    if (result.changes === 0) return res.status(404).json({ error: 'Keperluan tidak ditemukan.' });
    logAudit(req, 'purpose_update', `Memperbarui keperluan ${previous?.nama_keperluan || req.params.id} menjadi ${name}.`);
    res.json({ message: 'Keperluan diperbarui.' });
  } catch (error) {
    if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') return res.status(409).json({ error: 'Keperluan tersebut sudah ada.' });
    throw error;
  }
});

app.patch('/api/admin/purposes/:id/active', requireSuperAdmin, (req, res) => {
  const isActive = Number(Boolean(req.body?.is_active));
  const purpose = db.prepare('SELECT nama_keperluan FROM purposes WHERE id = ?').get(req.params.id);
  const result = db.prepare('UPDATE purposes SET is_active = ? WHERE id = ?').run(isActive, req.params.id);
  if (result.changes === 0) return res.status(404).json({ error: 'Keperluan tidak ditemukan.' });
  logAudit(req, 'purpose_status', `${purpose?.nama_keperluan || req.params.id}: ${isActive ? 'aktif' : 'nonaktif'}.`);
  res.json({ is_active: isActive });
});

app.delete('/api/admin/purposes/:id', requireSuperAdmin, (req, res) => {
  const purpose = db.prepare('SELECT nama_keperluan FROM purposes WHERE id = ?').get(req.params.id);
  const result = db.prepare('DELETE FROM purposes WHERE id = ?').run(req.params.id);
  if (result.changes === 0) return res.status(404).json({ error: 'Keperluan tidak ditemukan.' });
  logAudit(req, 'purpose_delete', `Menghapus keperluan ${purpose?.nama_keperluan || req.params.id}.`);
  res.json({ message: 'Keperluan berhasil dihapus.' });
});

app.get('/api/admin/settings', requireSuperAdmin, (req, res) => {
  res.json({ settings: adminSettings() });
});

app.put('/api/admin/settings', requireSuperAdmin, (req, res) => {
  const namaInstansi = typeof req.body?.nama_instansi === 'string' ? req.body.nama_instansi.trim() : '';
  const logo = req.body?.logo_sekolah;
  const serviceNote = req.body?.jam_layanan;
  if (!namaInstansi) return res.status(400).json({ error: 'Nama instansi wajib diisi.' });
  if (serviceNote !== undefined && (typeof serviceNote !== 'string' || serviceNote.length > 180)) {
    return res.status(400).json({ error: 'Catatan jam layanan maksimal 180 karakter.' });
  }
  if (logo !== undefined && typeof logo !== 'string') {
    return res.status(400).json({ error: 'Format logo tidak valid.' });
  }
  if (typeof logo === 'string' && logo && (
    logo.length > 3_000_000 ||
    !/^data:image\/(png|jpeg|webp);base64,[a-z0-9+/]+={0,2}$/i.test(logo)
  )) {
    return res.status(400).json({ error: 'Logo harus berupa PNG, JPEG, atau WebP dengan ukuran maksimal 2 MB.' });
  }

  const saveSettings = db.transaction(() => {
    db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
      .run('nama_instansi', namaInstansi);
    if (typeof logo === 'string') {
      db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
        .run('logo_sekolah', logo);
    }
    if (typeof serviceNote === 'string') {
      db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
        .run('jam_layanan', serviceNote.trim());
    }
  });
  saveSettings();
  logAudit(req, 'settings_update', `Memperbarui identitas instansi: ${namaInstansi} dan informasi jam layanan.`);
  res.json({ settings: adminSettings() });
});

app.put('/api/admin/work-hours', requireSuperAdmin, (req, res) => {
  const enabled = String(req.body?.jam_kerja_aktif ?? '');
  const openTime = typeof req.body?.jam_buka === 'string' ? req.body.jam_buka : '';
  const closeTime = typeof req.body?.jam_tutup === 'string' ? req.body.jam_tutup : '';
  const days = req.body?.hari_kerja;
  const message = typeof req.body?.pesan_luar_jam_kerja === 'string'
    ? req.body.pesan_luar_jam_kerja.trim()
    : '';
  const validTime = (value) => /^(?:[01]\d|2[0-3]):[0-5]\d$/.test(value);
  if (!['0', '1'].includes(enabled)) return res.status(400).json({ error: 'Status pembatasan jam kerja tidak valid.' });
  if (!validTime(openTime) || !validTime(closeTime) || openTime >= closeTime) {
    return res.status(400).json({ error: 'Jam buka dan tutup harus valid, dan jam tutup harus setelah jam buka.' });
  }
  if (!Array.isArray(days) || days.some((day) => !Number.isInteger(Number(day)) || Number(day) < 0 || Number(day) > 6)) {
    return res.status(400).json({ error: 'Pilih hari kerja yang valid.' });
  }
  if (message.length > 500) return res.status(400).json({ error: 'Pesan luar jam kerja maksimal 500 karakter.' });

  const workDays = [...new Set(days.map(Number))].sort((left, right) => left - right).join(',');
  const settingsToSave = {
    jam_kerja_aktif: enabled,
    jam_buka: openTime,
    jam_tutup: closeTime,
    hari_kerja: workDays,
    pesan_luar_jam_kerja: message || 'Pengisian buku tamu digital hanya dilayani pada jam kerja (Senin–Jumat, 07.00–15.30 WIB). Silakan kembali pada jam operasional.'
  };
  db.transaction(() => {
    const saveSetting = db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
    for (const [key, value] of Object.entries(settingsToSave)) saveSetting.run(key, value);
  })();
  logAudit(req, 'work_hours_update', `Jam kerja ${enabled === '1' ? 'aktif' : 'nonaktif'}: ${openTime}-${closeTime}, hari ${workDays || 'tidak ada'}.`);
  const settings = adminSettings();
  res.json({ settings, jam_kerja: cekStatusJamKerja(settings) });
});

app.put('/api/admin/account', async (req, res) => {
  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const currentPassword = typeof req.body?.current_password === 'string' ? req.body.current_password : '';
  const newPassword = typeof req.body?.new_password === 'string' ? req.body.new_password : '';
  if (!/^[a-zA-Z0-9._-]{3,32}$/.test(username)) {
    return res.status(400).json({ error: 'Username harus 3-32 karakter: huruf, angka, titik, garis bawah, atau tanda hubung.' });
  }
  if (newPassword.length < 8) return res.status(400).json({ error: 'Password baru minimal 8 karakter.' });

  const admin = db.prepare('SELECT id, password_hash FROM admins WHERE id = ?').get(req.session.adminId);
  if (!admin || !(await bcrypt.compare(currentPassword, admin.password_hash))) {
    return res.status(401).json({ error: 'Password saat ini tidak sesuai.' });
  }

  try {
    const passwordHash = await bcrypt.hash(newPassword, 12);
    db.prepare('UPDATE admins SET username = ?, password_hash = ? WHERE id = ?')
      .run(username, passwordHash, req.session.adminId);
    req.session.admin.username = username;
    logAudit(req, 'account_self_update', `Admin memperbarui username menjadi ${username}.`);
    req.session.save((error) => {
      if (error) return res.status(500).json({ error: 'Perubahan akun tersimpan, tetapi sesi gagal diperbarui.' });
      res.json({ admin: req.session.admin, message: 'Akun admin berhasil diperbarui.' });
    });
  } catch (error) {
    if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') return res.status(409).json({ error: 'Username sudah digunakan.' });
    throw error;
  }
});

app.get('/api/admin/accounts', requireSuperAdmin, (req, res) => {
  const accounts = db.prepare(`
    SELECT id, username, nama_lengkap, role, created_at
    FROM admins ORDER BY id
  `).all();
  res.json({ accounts });
});

app.post('/api/admin/accounts', requireSuperAdmin, async (req, res) => {
  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const namaLengkap = typeof req.body?.nama_lengkap === 'string' ? req.body.nama_lengkap.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const role = req.body?.role;
  if (!/^[a-zA-Z0-9._-]{3,32}$/.test(username)) return res.status(400).json({ error: 'Username harus 3-32 karakter dan hanya berisi huruf, angka, titik, garis bawah, atau tanda hubung.' });
  if (!namaLengkap) return res.status(400).json({ error: 'Nama lengkap wajib diisi.' });
  if (password.length < 8) return res.status(400).json({ error: 'Password minimal 8 karakter.' });
  if (!['super_admin', 'operator'].includes(role)) return res.status(400).json({ error: 'Role tidak valid.' });

  try {
    const passwordHash = await bcrypt.hash(password, 12);
    const result = db.prepare(`
      INSERT INTO admins (username, password_hash, nama_lengkap, role)
      VALUES (?, ?, ?, ?)
    `).run(username, passwordHash, namaLengkap, role);
    logAudit(req, 'admin_create', `Membuat akun ${username} dengan role ${role}.`);
    res.status(201).json({ account: { id: result.lastInsertRowid, username, nama_lengkap: namaLengkap, role } });
  } catch (error) {
    if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') return res.status(409).json({ error: 'Username sudah digunakan.' });
    console.error('Create admin failed:', error);
    res.status(500).json({ error: 'Akun tidak dapat dibuat.' });
  }
});

app.put('/api/admin/accounts/:id', requireSuperAdmin, (req, res) => {
  const id = Number(req.params.id);
  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const namaLengkap = typeof req.body?.nama_lengkap === 'string' ? req.body.nama_lengkap.trim() : '';
  const role = req.body?.role;
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'ID akun tidak valid.' });
  if (!/^[a-zA-Z0-9._-]{3,32}$/.test(username)) return res.status(400).json({ error: 'Username harus 3-32 karakter dan hanya berisi huruf, angka, titik, garis bawah, atau tanda hubung.' });
  if (!namaLengkap) return res.status(400).json({ error: 'Nama lengkap wajib diisi.' });
  if (!['super_admin', 'operator'].includes(role)) return res.status(400).json({ error: 'Role tidak valid.' });

  const existing = db.prepare('SELECT id, username, role FROM admins WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: 'Akun admin tidak ditemukan.' });
  if (existing.role === 'super_admin' && role !== 'super_admin') {
    const superAdminCount = db.prepare("SELECT COUNT(*) AS count FROM admins WHERE role = 'super_admin'").get().count;
    if (superAdminCount <= 1) return res.status(409).json({ error: 'Tidak dapat menurunkan role satu-satunya Super Admin.' });
  }

  try {
    db.prepare('UPDATE admins SET username = ?, nama_lengkap = ?, role = ? WHERE id = ?')
      .run(username, namaLengkap, role, id);
    if (id === req.admin.id) {
      req.session.admin = { ...req.session.admin, username, nama_lengkap: namaLengkap, role };
    }
    logAudit(req, 'admin_update', `Memperbarui akun ${existing.username}: username ${username}, role ${role}.`);
    res.json({ message: 'Akun admin diperbarui.', account: { id, username, nama_lengkap: namaLengkap, role } });
  } catch (error) {
    if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') return res.status(409).json({ error: 'Username sudah digunakan.' });
    console.error('Update admin failed:', error);
    res.status(500).json({ error: 'Akun admin tidak dapat diperbarui.' });
  }
});

app.patch('/api/admin/accounts/:id/password', requireSuperAdmin, async (req, res) => {
  const id = Number(req.params.id);
  const password = typeof req.body?.new_password === 'string' ? req.body.new_password : '';
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'ID akun tidak valid.' });
  if (password.length < 8) return res.status(400).json({ error: 'Password minimal 8 karakter.' });
  const account = db.prepare('SELECT id, username FROM admins WHERE id = ?').get(id);
  if (!account) return res.status(404).json({ error: 'Akun admin tidak ditemukan.' });
  const passwordHash = await bcrypt.hash(password, 12);
  db.prepare('UPDATE admins SET password_hash = ? WHERE id = ?').run(passwordHash, id);
  logAudit(req, 'admin_password_reset', `Reset password akun ${account.username}.`);
  res.json({ message: `Password ${account.username} berhasil direset.` });
});

app.delete('/api/admin/accounts/:id', requireSuperAdmin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'ID akun tidak valid.' });
  if (id === req.admin.id) return res.status(400).json({ error: 'Anda tidak dapat menghapus akun yang sedang digunakan.' });
  const account = db.prepare('SELECT id, username, role FROM admins WHERE id = ?').get(id);
  if (!account) return res.status(404).json({ error: 'Akun admin tidak ditemukan.' });
  if (account.role === 'super_admin') {
    const superAdminCount = db.prepare("SELECT COUNT(*) AS count FROM admins WHERE role = 'super_admin'").get().count;
    if (superAdminCount <= 1) return res.status(409).json({ error: 'Tidak dapat menghapus satu-satunya Super Admin.' });
  }
  db.prepare('DELETE FROM admins WHERE id = ?').run(id);
  logAudit(req, 'admin_delete', `Menghapus akun ${account.username}.`);
  res.json({ message: `Akun ${account.username} berhasil dihapus.` });
});

app.get('/api/admin/backup', requireSuperAdmin, async (req, res) => {
  const databasePath = path.resolve(process.env.DB_PATH || './data/bukutamu.db');
  const temporaryPath = path.join(os.tmpdir(), `bukutamu-backup-${process.pid}-${Date.now()}.db`);
  try {
    await db.backup(temporaryPath);
    logAudit(req, 'database_backup', 'Mengunduh backup database SQLite.');
    const downloadName = `backup-bukutamu-${jakartaDate()}.db`;
    res.download(temporaryPath, downloadName, (error) => {
      fs.rmSync(temporaryPath, { force: true });
      if (error && !res.headersSent) res.status(500).json({ error: 'Backup database gagal dikirim.' });
    });
  } catch (error) {
    fs.rmSync(temporaryPath, { force: true });
    console.error('Database backup failed:', error);
    res.status(500).json({ error: 'Backup database gagal dibuat.' });
  }
});

app.get('/api/admin/database-status', requireSuperAdmin, (req, res) => {
  const databasePath = path.resolve(process.env.DB_PATH || './data/bukutamu.db');
  try {
    const databaseStats = fs.statSync(databasePath);
    const lastBackup = db.prepare(`
      SELECT created_at
      FROM audit_logs
      WHERE aksi = 'database_backup'
      ORDER BY id DESC
      LIMIT 1
    `).get();
    res.set('Cache-Control', 'no-store');
    res.json({
      database_path: databasePath,
      size_bytes: databaseStats.size,
      last_backup: lastBackup?.created_at || null
    });
  } catch (error) {
    res.status(500).json({ error: 'Status database tidak dapat dibaca.' });
  }
});

const uploadRestoreDatabase = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 100 * 1024 * 1024, files: 1 },
  fileFilter: (req, file, callback) => {
    if (!file.originalname.toLowerCase().endsWith('.db')) {
      return callback(new multer.MulterError('LIMIT_UNEXPECTED_FILE', 'database'));
    }
    callback(null, true);
  }
});

app.post('/api/admin/restore', requireSuperAdmin, uploadRestoreDatabase.single('database'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'File database .db wajib dipilih.' });
  if (req.file.buffer.length < 16 || req.file.buffer.subarray(0, 16).toString('ascii') !== 'SQLite format 3\0') {
    return res.status(400).json({ error: 'File bukan database SQLite yang valid.' });
  }

  const databasePath = path.resolve(process.env.DB_PATH || './data/bukutamu.db');
  const temporaryPath = path.join(os.tmpdir(), `bukutamu-restore-${process.pid}-${Date.now()}.db`);
  fs.writeFileSync(temporaryPath, req.file.buffer);

  let validDatabase = null;
  try {
    const Database = require('better-sqlite3');
    validDatabase = new Database(temporaryPath, { readonly: true });
    validDatabase.prepare('PRAGMA quick_check').get();
    const table = validDatabase.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'guests'").get();
    if (!table) throw new Error('Database tidak memiliki tabel guests.');
  } catch (error) {
    fs.rmSync(temporaryPath, { force: true });
    if (validDatabase) validDatabase.close();
    return res.status(400).json({ error: 'File database tidak valid atau rusak.' });
  }

  try {
    validDatabase.close();
    logAudit(req, 'database_restore', 'Restore database SQLite berhasil diajukan.');
    db.close();
    fs.copyFileSync(temporaryPath, databasePath);
    fs.rmSync(temporaryPath, { force: true });
    res.json({ message: 'Database berhasil direstore. Server akan dimuat ulang.', restartRequired: true });
    setTimeout(() => process.exit(0), 100);
  } catch (error) {
    fs.rmSync(temporaryPath, { force: true });
    console.error('Database restore failed:', error);
    res.status(500).json({ error: 'Database tidak dapat direstore.' });
  }
});

app.get('/api/admin/audit-logs', requireSuperAdmin, (req, res) => {
  const clauses = [];
  const params = {};
  const query = typeof req.query.q === 'string' ? req.query.q.trim() : '';
  const username = typeof req.query.username === 'string' ? req.query.username.trim() : '';
  const action = typeof req.query.action === 'string' ? req.query.action.trim() : '';
  const from = typeof req.query.from === 'string' ? req.query.from : '';
  const to = typeof req.query.to === 'string' ? req.query.to : '';
  if (query) {
    clauses.push('(admin_username LIKE @query OR aksi LIKE @query OR detail LIKE @query)');
    params.query = `%${query}%`;
  }
  if (username) {
    clauses.push('admin_username LIKE @username');
    params.username = `%${username}%`;
  }
  if (action) {
    clauses.push('aksi = @action');
    params.action = action;
  }
  if (/^\d{4}-\d{2}-\d{2}$/.test(from)) {
    clauses.push('date(created_at) >= @from');
    params.from = from;
  }
  if (/^\d{4}-\d{2}-\d{2}$/.test(to)) {
    clauses.push('date(created_at) <= @to');
    params.to = to;
  }
  const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  const logs = db.prepare(`
    SELECT id, admin_id, admin_username, aksi, detail, created_at
    FROM audit_logs ${where}
    ORDER BY datetime(created_at) DESC, id DESC LIMIT 500
  `).all(params);
  const actions = db.prepare('SELECT DISTINCT aksi FROM audit_logs ORDER BY aksi').all().map((row) => row.aksi);
  res.json({ logs, actions });
});

app.use(express.static(path.join(__dirname, 'public'), {
  setHeaders: (res, filePath) => {
    if (/[/\\](index\.html|login\.html|admin\.html)$/.test(filePath)) {
      res.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
      res.set('Pragma', 'no-cache');
      res.set('Expires', '0');
    }
  }
}));

app.get(['/', '/index.html'], (req, res) => {
  res.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.set('Pragma', 'no-cache');
  res.set('Expires', '0');
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/health', (req, res) => {
  res.status(200).json({ status: 'ok' });
});

app.get('/api/public/init', (req, res) => {
  res.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.set('Pragma', 'no-cache');
  res.set('Expires', '0');
  const settings = adminSettings();
  const jamKerja = cekStatusJamKerja(settings);
  const departments = db.prepare(
    'SELECT id, nama_bagian, nama_pejabat FROM departments WHERE is_active = 1 ORDER BY id'
  ).all();

  res.json({ settings, departments, jam_kerja: jamKerja });
});

app.get('/api/public/departments', (req, res) => {
  const departments = db.prepare(`
    SELECT id, nama_bagian, nama_pejabat
    FROM departments WHERE is_active = 1 ORDER BY id
  `).all();
  res.json({ departments });
});

app.get('/api/public/purposes', (req, res) => {
  const purposes = db.prepare(`
    SELECT id, nama_keperluan
    FROM purposes WHERE is_active = 1 ORDER BY nama_keperluan COLLATE NOCASE
  `).all();
  res.json({ purposes });
});

app.get('/api/public/guests/lookup', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const rawQuery = [req.query.q, req.query.nik, req.query.nama]
    .find((value) => typeof value === 'string' && value.trim() !== '');
  const query = typeof rawQuery === 'string' ? rawQuery.trim() : '';
  const isNumericQuery = /^\d+$/.test(query);
  if ((isNumericQuery && query.length < 4) || (!isNumericQuery && query.length < 3)) {
    return res.json([]);
  }

  const escapedQuery = query.replace(/[\\%_]/g, '\\$&');
  const guests = db.prepare(`
    WITH latest_guests AS (
      SELECT nik, nama_lengkap, no_hp, email, instansi, kota_instansi, waktu_masuk,
        ROW_NUMBER() OVER (PARTITION BY nik ORDER BY id DESC) AS row_number
      FROM guests
    )
    SELECT nik, nama_lengkap, no_hp, email, instansi, kota_instansi, waktu_masuk AS tanggal
    FROM latest_guests
    WHERE row_number = 1
      AND (nik LIKE @pattern ESCAPE '\\' OR LOWER(nama_lengkap) LIKE LOWER(@pattern) ESCAPE '\\')
    ORDER BY datetime(waktu_masuk) DESC
    LIMIT 8
  `).all({ pattern: `%${escapedQuery}%` });

  res.json(guests);
});

const publicBurstWindowMs = 15 * 1000;
const publicBurstLimit = 5;
const publicBurstRequests = new WeakMap();

function getPublicBurstRecord(req) {
  const source = req.socket;
  const now = Date.now();
  let record = publicBurstRequests.get(source);
  if (!record || now - record.windowStart >= publicBurstWindowMs) {
    record = { windowStart: now, count: 0 };
    publicBurstRequests.set(source, record);
  }
  record.count += 1;
  return record;
}

function parseSafeImageData(value, fieldName) {
  if (typeof value !== 'string' || value.trim() === '') {
    return { error: `${fieldName} wajib diisi dengan format gambar yang valid.` };
  }

  const match = value.match(/^data:(image\/(?:png|jpeg|webp));base64,([A-Za-z0-9+/]+={0,2})$/);
  if (!match) {
    return { error: `${fieldName} harus menggunakan format data:image/png, data:image/jpeg, atau data:image/webp.` };
  }

  let buffer;
  try {
    buffer = Buffer.from(match[2], 'base64');
  } catch (_) {
    return { error: `${fieldName} tidak valid atau formatnya rusak.` };
  }

  if (buffer.length > 1.5 * 1024 * 1024) {
    const fieldLabel = fieldName.toLowerCase();
    return { error: `Ukuran ${fieldLabel} maksimal 1.5 MB.` };
  }

  const mimeType = match[1];
  const isPng = mimeType === 'image/png' && buffer.length >= 8
    && buffer.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
  const isJpeg = mimeType === 'image/jpeg' && buffer.length >= 4
    && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  const isWebp = mimeType === 'image/webp' && buffer.length >= 12
    && buffer.subarray(0, 4).toString('ascii') === 'RIFF'
    && buffer.subarray(8, 12).toString('ascii') === 'WEBP';

  if (!isPng && !isJpeg && !isWebp) {
    return { error: `${fieldName} bukan gambar PNG, JPEG, atau WEBP yang valid.` };
  }
  return { buffer, mimeType };
}

app.post('/api/public/guests', (req, res) => {
  const jamKerja = cekStatusJamKerja(adminSettings());
  if (!jamKerja.buka) return res.status(403).json({ error: jamKerja.pesan });

  const burst = getPublicBurstRecord(req);
  if (burst.count > publicBurstLimit) {
    res.set('Retry-After', String(Math.ceil((publicBurstWindowMs - (Date.now() - burst.windowStart)) / 1000)));
    return res.status(429).json({
      error: 'Kiriman terlalu cepat. Tunggu beberapa saat sebelum mengisi tamu berikutnya.'
    });
  }
  const guest = req.body || {};
  const requiredFields = [
    'nik',
    'nama_lengkap',
    'no_hp',
    'kota_instansi',
    'bagian_tujuan',
    'keperluan',
    'foto_base64',
    'ttd_base64'
  ];
  const missingFields = requiredFields.filter(
    (field) => typeof guest[field] !== 'string' || guest[field].trim() === ''
  );

  if (!['Tamu Umum/Dinas', 'Orang Tua/Wali Siswa', 'Alumni', 'Kurir/Pengantar Barang/Dokumen', 'Tamu Undangan/Acara'].includes(guest.jenis_tamu)) {
    missingFields.push('jenis_tamu');
  }
  const jumlahOrang = Number(guest.jumlah_orang);
  if (!Number.isInteger(jumlahOrang) || jumlahOrang < 1) missingFields.push('jumlah_orang');

  if (missingFields.length > 0) {
    return res.status(400).json({
      error: 'Mohon lengkapi semua data wajib.',
      fields: missingFields
    });
  }

  const nik = guest.nik.trim();
  if (!/^\d{16}$/.test(nik)) {
    return res.status(400).json({ error: 'NIK harus tepat 16 digit angka.' });
  }

  const bagianInput = guest.bagian_tujuan.trim();
  const validDepartments = db.prepare(
    'SELECT nama_bagian, nama_pejabat FROM departments WHERE is_active = 1'
  ).all().map((department) => department.nama_pejabat
    ? `${department.nama_pejabat} - ${department.nama_bagian}`
    : department.nama_bagian);
  if (!validDepartments.includes(bagianInput)) {
    return res.status(400).json({ error: 'Bagian yang dituju harus dipilih dari daftar yang tersedia.' });
  }

  const keperluanInput = guest.keperluan.trim();
  const validPurposes = db.prepare(
    'SELECT nama_keperluan FROM purposes WHERE is_active = 1'
  ).all().map((purpose) => purpose.nama_keperluan);
  if (!validPurposes.includes(keperluanInput)) {
    return res.status(400).json({ error: 'Keperluan harus dipilih dari daftar yang tersedia.' });
  }

  const phoneDigits = guest.no_hp.replace(/\D/g, '');
  if (!/^\d{8,15}$/.test(phoneDigits)) {
    return res.status(400).json({ error: 'Nomor HP harus terdiri dari 8 sampai 15 digit angka.' });
  }

  const photoImage = parseSafeImageData(guest.foto_base64, 'Foto');
  if (photoImage.error) return res.status(400).json({ error: photoImage.error });

  const signatureImage = parseSafeImageData(guest.ttd_base64, 'Tanda tangan');
  if (signatureImage.error) return res.status(400).json({ error: signatureImage.error });

  const photoSize = photoImage.buffer.length;
  if (photoSize < 10 * 1024) {
    return res.status(400).json({ error: 'Ukuran foto tidak wajar. Gunakan hasil jepretan kamera yang jelas.' });
  }

  const insertGuest = db.prepare(`
    INSERT INTO guests (
      nik, nama_lengkap, no_hp, email, instansi, kota_instansi,
      bagian_tujuan, keperluan, foto_base64, ttd_base64, jenis_tamu, jumlah_orang
    ) VALUES (
      @nik, @nama_lengkap, @no_hp, @email, @instansi, @kota_instansi,
      @bagian_tujuan, @keperluan, @foto_base64, @ttd_base64, @jenis_tamu, @jumlah_orang
    )
  `);
  const guestData = {
    nik,
    nama_lengkap: guest.nama_lengkap.trim(),
    no_hp: phoneDigits,
    email: typeof guest.email === 'string' ? guest.email.trim() : '',
    instansi: typeof guest.instansi === 'string' && guest.instansi.trim()
      ? guest.instansi.trim()
      : 'Umum / Pribadi',
    kota_instansi: guest.kota_instansi.trim(),
    bagian_tujuan: guest.bagian_tujuan.trim(),
    keperluan: guest.keperluan.trim(),
    foto_base64: guest.foto_base64,
    ttd_base64: guest.ttd_base64,
    jenis_tamu: ['Tamu Umum/Dinas', 'Orang Tua/Wali Siswa', 'Alumni', 'Kurir/Pengantar Barang/Dokumen', 'Tamu Undangan/Acara'].includes(guest.jenis_tamu)
      ? guest.jenis_tamu
      : 'Tamu Umum/Dinas',
    jumlah_orang: Number.isInteger(Number(guest.jumlah_orang)) && Number(guest.jumlah_orang) >= 1
      ? Number(guest.jumlah_orang)
      : 1
  };
  const saveGuest = db.transaction(() => {
    const today = jakartaDate();
    const duplicate = db.prepare("SELECT 1 FROM guests WHERE nik = ? AND date(waktu_masuk, '+7 hours') = ? LIMIT 1")
      .get(guestData.nik, today);
    if (duplicate) {
      const duplicateError = new Error('NIK ini sudah tercatat mengisi buku tamu hari ini. Satu NIK hanya dapat mengisi 1 kali dalam sehari.');
      duplicateError.statusCode = 409;
      throw duplicateError;
    }

    return insertGuest.run(guestData);
  });
  try {
    const result = saveGuest();
    res.status(201).json({ id: result.lastInsertRowid, message: 'Data tamu berhasil disimpan.' });
  } catch (error) {
    if (error.statusCode === 409) {
      return res.status(409).json({ error: error.message });
    }
    console.error('Gagal menyimpan tamu:', error);
    return res.status(500).json({ error: 'Data tamu gagal disimpan.' });
  }
});

app.listen(port, '0.0.0.0', () => {
  console.log(`Buku Tamu berjalan di 0.0.0.0:${port}`);
});