const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const fs = require('fs');

const dbPath = path.resolve(__dirname, 'database.sqlite');

const db = new sqlite3.Database(dbPath, (err) => {
  if (err) {
    console.error('[DB] Error conectando a SQLite:', err.message);
  } else {
    console.log('[DB] Conectado a SQLite exitosamente.');
    try { fs.chmodSync(dbPath, 0o600); } catch (_) {}
  }
});

if (typeof db.configure === 'function') {
  db.configure('busyTimeout', 5000);
}

// Promisify SQLite methods for async/await usage in server.js
const query = (sql, params = []) => {
  return new Promise((resolve, reject) => {
    // If it's a SELECT query, use .all
    if (sql.trim().toUpperCase().startsWith('SELECT')) {
      db.all(sql, params, (err, rows) => {
        if (err) reject(err);
        else resolve({ rows, rowCount: rows.length });
      });
    } else {
      // If it's INSERT/UPDATE/DELETE, use .run
      db.run(sql, params, function (err) {
        if (err) reject(err);
        else resolve({ changes: this.changes, lastID: this.lastID, rowCount: this.changes });
      });
    }
  });
};

// Configurar WAL, busy_timeout, esquema, migraciones y seed inicial secuencialmente sin carrera isFirstRun
const initDB = () => new Promise((resolve, reject) => {
  let settled = false;
  const fail = (err) => {
    if (!settled) {
      settled = true;
      console.error('[DB] Error inicializando SQLite:', err.message);
      reject(err);
    }
  };

  db.serialize(() => {
    db.run('PRAGMA journal_mode = WAL;', (err) => { if (err) fail(err); });
    db.run('PRAGMA busy_timeout = 5000;', (err) => { if (err) fail(err); });
    db.run('PRAGMA synchronous = NORMAL;', (err) => { if (err) fail(err); });

    db.run(`
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL,
        hwid TEXT,
        alias TEXT,
        expiration_date TEXT NOT NULL,
        expires_at_ms INTEGER DEFAULT 0,
        max_connections INTEGER DEFAULT 1,
        bytes_used INTEGER DEFAULT 0,
        data_limit_bytes INTEGER DEFAULT 0,
        user_id TEXT,
        entity_version INTEGER DEFAULT 1,
        tier TEXT DEFAULT 'VIP',
        multilogin_locked_until_ms INTEGER DEFAULT 0,
        status TEXT DEFAULT 'active',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
      )
    `, (err) => { if (err) fail(err); });

    db.run(`
      CREATE TABLE IF NOT EXISTS admin_config (
        key TEXT PRIMARY KEY,
        value TEXT
      )
    `, (err) => { if (err) fail(err); });

    const migrations = [
      'ALTER TABLE users ADD COLUMN alias TEXT;',
      'ALTER TABLE users ADD COLUMN bytes_used INTEGER DEFAULT 0;',
      'ALTER TABLE users ADD COLUMN data_limit_bytes INTEGER DEFAULT 0;',
      'ALTER TABLE users ADD COLUMN expires_at_ms INTEGER DEFAULT 0;',
      'ALTER TABLE users ADD COLUMN user_id TEXT;',
      'ALTER TABLE users ADD COLUMN entity_version INTEGER DEFAULT 1;',
      "ALTER TABLE users ADD COLUMN tier TEXT DEFAULT 'VIP';",
      'ALTER TABLE users ADD COLUMN multilogin_locked_until_ms INTEGER DEFAULT 0;'
    ];

    for (const sql of migrations) {
      db.run(sql, (err) => {
        if (err && !/duplicate column name/i.test(err.message)) {
          fail(err);
        }
      });
    }

    const randomPassword = require('node:crypto').randomBytes(18).toString('base64url');
    const hashedPassword = require('./backend-security').hashPassword(randomPassword);

    db.run("INSERT OR IGNORE INTO admin_config (key, value) VALUES ('admin_user', 'admin')", (err) => {
      if (err) fail(err);
    });
    db.run("INSERT OR IGNORE INTO admin_config (key, value) VALUES ('admin_pass', ?)", [hashedPassword], function (err) {
      if (err) return fail(err);
      if (this.changes > 0) {
        console.log('\n=================================================');
        console.log('✅ INSTALACIÓN COMPLETADA: PANEL WEB INICIADO');
        console.log('👤 Usuario Admin: admin');
        console.log(`🔑 Contraseña Temporal: ${randomPassword}`);
        console.log('⚠️ DEBES CAMBIAR LA CONTRASEÑA EN TU PRIMER LOGIN!');
        console.log('=================================================\n');
      }
    });
    db.run("INSERT OR IGNORE INTO admin_config (key, value) VALUES ('needs_password_change', 'true')", (err) => {
      if (err) return fail(err);
      try { fs.chmodSync(dbPath, 0o600); } catch (_) {}
      if (!settled) {
        settled = true;
        resolve();
      }
    });
  });
});

const ready = initDB().then(async () => {
  try {
    const res = await query('SELECT id, expiration_date FROM users WHERE COALESCE(expires_at_ms, 0) = 0');
    for (const row of res.rows) {
      const ms = Date.parse(row.expiration_date);
      if (Number.isFinite(ms) && ms > 0) {
        await query('UPDATE users SET expires_at_ms = ? WHERE id = ?', [ms, row.id]);
      }
    }
  } catch (_) {}
});

async function getConfig(key, defaultValue = null) {
  await ready;
  const res = await query('SELECT value FROM admin_config WHERE key = ?', [key]);
  return res.rows[0]?.value ?? defaultValue;
}

async function setConfig(key, value) {
  await ready;
  await query('INSERT OR REPLACE INTO admin_config (key, value) VALUES (?, ?)', [key, String(value)]);
}

module.exports = {
  query: async (sql, params) => { await ready; return query(sql, params); },
  getConfig,
  setConfig,
  ready,
  db
};
