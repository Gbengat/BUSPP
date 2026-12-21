require('dotenv').config();
const express = require('express');
const mysql = require('mysql2/promise');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const PIN_PEPPER = process.env.PIN_PEPPER || '';

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// Database Pool (supports both local Docker MySQL and TiDB Cloud TLS)
const pool = mysql.createPool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER,
  password: process.env.DB_PASS,
  database: process.env.DB_NAME,
  waitForConnections: true,
  connectionLimit: 10,
  ssl: process.env.DB_SSL === 'true' ? { rejectUnauthorized: true } : undefined,
});

// Input & Spreadsheet Formula-Injection Sanitizer
function sanitize(val) {
  if (typeof val !== 'string') return val;
  return val
    .trim()
    .replace(/[<>]/g, '')
    .replace(/^[=+\-@\t\r]+/, '');
}

// Hash-Chained Audit Logger (Runs inside DB transaction)
async function logAudit(conn, actor, actionType, targetRef, beforeState, afterState, ip) {
  const [lastRows] = await conn.query(
    'SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1 FOR UPDATE'
  );
  const prevHash = lastRows.length > 0 ? lastRows[0].entry_hash : '0'.repeat(64);
  const timestamp = new Date().toISOString();
  const payload = JSON.stringify({
    prevHash,
    timestamp,
    actor: actor.staff_id,
    actionType,
    targetRef,
    beforeState,
    afterState,
  });
  const entryHash = crypto.createHash('sha256').update(payload).digest('hex');

  await conn.query(
    `INSERT INTO audit_logs
      (actor_staff_id, actor_name, actor_role, school_code, action_type, target_ref, before_state, after_state, ip_address, prev_hash, entry_hash)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      actor.staff_id,
      actor.full_name,
      actor.role,
      actor.school_code || null,
      actionType,
      targetRef || null,
      beforeState ? JSON.stringify(beforeState) : null,
      afterState ? JSON.stringify(afterState) : null,
      ip || null,
      prevHash,
      entryHash,
    ]
  );
}

// Rate limiter for login
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  message: { error: 'Too many login attempts. Please wait 15 minutes.' },
});

// Auth Middleware
function requireAuth(req, res, next) {
  const token = req.cookies.buspp_session;
  if (!token) return res.status(401).json({ error: 'Authentication required' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired session' });
  }
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Insufficient privileges' });
    }
    next();
  };
}

// 1. Health Check
app.get('/api/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'ok', service: 'BUSPP' });
  } catch (err) {
    res.status(500).json({ status: 'error', message: err.message });
  }
});

// 2. Login (Staff ID + 6-digit PIN)
app.post('/api/auth/login', loginLimiter, async (req, res) => {
  const staffId = sanitize(req.body.staff_id || '');
  const pin = String(req.body.pin || '');
  const conn = await pool.getConnection();
  try {
    const [rows] = await conn.query(
      `SELECT u.*, s.code AS school_code
       FROM users u LEFT JOIN schools s ON u.school_id = s.id
       WHERE u.staff_id = ?`,
      [staffId]
    );
    if (!rows.length) {
      return res.status(401).json({ error: 'Invalid Staff ID or PIN' });
    }
    const user = rows[0];
    if (user.locked_until && new Date(user.locked_until) > new Date()) {
      return res.status(423).json({ error: 'Account temporarily locked due to failed attempts' });
    }

    const valid = await bcrypt.compare(pin + PIN_PEPPER, user.pin_hash);
    if (!valid) {
      const attempts = user.failed_attempts + 1;
      const lockUntil = attempts >= 5 ? new Date(Date.now() + 15 * 60 * 1000) : null;
      await conn.query('UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?', [
        attempts,
        lockUntil,
        user.id,
      ]);
      return res.status(401).json({ error: 'Invalid Staff ID or PIN' });
    }

    await conn.query('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?', [
      user.id,
    ]);

    const tokenPayload = {
      id: user.id,
      staff_id: user.staff_id,
      full_name: user.full_name,
      role: user.role,
      school_id: user.school_id,
      school_code: user.school_code,
    };
    const token = jwt.sign(tokenPayload, JWT_SECRET, { expiresIn: '8h' });

    res.cookie('buspp_session', token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      maxAge: 8 * 60 * 60 * 1000,
    });

    await conn.beginTransaction();
    await logAudit(conn, tokenPayload, 'AUTH_LOGIN', user.staff_id, null, { success: true }, req.ip);
    await conn.commit();

    res.json({ user: tokenPayload, must_change_pin: Boolean(user.must_change_pin) });
  } finally {
    conn.release();
  }
});

// 3. Coordinator / Super Admin PIN Reset
app.post('/api/pins/reset', requireAuth, requireRole('SUPER_ADMIN', 'COORDINATOR'), async (req, res) => {
  const targetStaffId = sanitize(req.body.staff_id || '');
  const forceChange = req.body.force_change !== false;
  const customPin = req.body.custom_pin ? String(req.body.custom_pin).trim() : null;
  const newPin = customPin || String(crypto.randomInt(100000, 999999));

  if (!/^\d{6}$/.test(newPin)) {
    return res.status(400).json({ error: 'PIN must be exactly 6 digits' });
  }

  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows] = await conn.query(
      'SELECT id, staff_id, full_name, school_id FROM users WHERE staff_id = ?',
      [targetStaffId]
    );
    if (!rows.length) {
      await conn.rollback();
      return res.status(404).json({ error: 'Lecturer not found' });
    }
    const target = rows[0];

    // RBAC: Coordinators can only reset PINs inside their own school
    if (req.user.role === 'COORDINATOR' && target.school_id !== req.user.school_id) {
      await logAudit(
        conn,
        req.user,
        'RBAC_VIOLATION_BLOCKED',
        target.staff_id,
        null,
        { reason: 'Cross-school PIN reset blocked' },
        req.ip
      );
      await conn.commit();
      return res.status(403).json({ error: 'Cannot reset PIN for a lecturer in another school' });
    }

    const pinHash = await bcrypt.hash(newPin + PIN_PEPPER, 12);
    await conn.query(
      'UPDATE users SET pin_hash = ?, must_change_pin = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?',
      [pinHash, forceChange ? 1 : 0, target.id]
    );

    await logAudit(
      conn,
      req.user,
      'PIN_RESET',
      target.staff_id,
      { must_change_pin: 'previous' },
      { must_change_pin: forceChange },
      req.ip
    );
    await conn.commit();

    res.json({ staff_id: target.staff_id, temporary_pin: newPin, must_change_pin: forceChange });
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ error: err.message });
  } finally {
    conn.release();
  }
});

// 4. Bulk Student Intake & Auto-Grouping into Groups of 3
app.post('/api/groups/bulk', requireAuth, requireRole('SUPER_ADMIN', 'COORDINATOR'), async (req, res) => {
  const { school_id, department_id, supervisor_id, students } = req.body;
  if (!Array.isArray(students) || students.length === 0) {
    return res.status(400).json({ error: 'No students provided' });
  }
  if (req.user.role === 'COORDINATOR' && Number(school_id) !== req.user.school_id) {
    return res.status(403).json({ error: 'Cross-school intake blocked' });
  }

  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    let createdGroups = 0;

    for (let i = 0; i < students.length; i += 3) {
      const chunk = students.slice(i, i + 3);
      const groupCode = `GRP-${school_id}-${Date.now().toString(36).toUpperCase()}-${createdGroups + 1}`;
      const [grpResult] = await conn.query(
        'INSERT INTO project_groups (school_id, department_id, group_code, supervisor_id) VALUES (?, ?, ?, ?)',
        [school_id, department_id, groupCode, supervisor_id]
      );
      createdGroups++;

      for (const s of chunk) {
        await conn.query(
          'INSERT IGNORE INTO students (matric_no, full_name, school_id, department_id, group_id) VALUES (?, ?, ?, ?, ?)',
          [sanitize(s.matric_no), sanitize(s.full_name), school_id, department_id, grpResult.insertId]
        );
      }
    }

    await logAudit(
      conn,
      req.user,
      'BULK_GROUP_INTAKE',
      `SCHOOL:${school_id}`,
      null,
      { students_count: students.length, groups_created: createdGroups },
      req.ip
    );
    await conn.commit();

    res.json({ groups_created: createdGroups, students_processed: students.length });
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ error: err.message });
  } finally {
    conn.release();
  }
});

// 5. Fetch Immutable Audit Logs (Super Admin & Coordinator)
app.get('/api/audit', requireAuth, requireRole('SUPER_ADMIN', 'COORDINATOR'), async (req, res) => {
  const params = [];
  let query = 'SELECT * FROM audit_logs';
  if (req.user.role === 'COORDINATOR') {
    query += ' WHERE school_code = ?';
    params.push(req.user.school_code);
  }
  query += ' ORDER BY id DESC LIMIT 200';
  const [rows] = await pool.query(query, params);
  res.json(rows);
});

app.listen(PORT, () => console.log(`BUSPP running on port ${PORT}`));
