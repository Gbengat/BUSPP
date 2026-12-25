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

const pool = mysql.createPool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER,
  password: process.env.DB_PASS,
  database: process.env.DB_NAME || 'buspp_portal',
  waitForConnections: true,
  connectionLimit: 10,
  ssl: process.env.DB_SSL === 'true' ? { rejectUnauthorized: true } : undefined,
});

function sanitize(val, maxLen = 150) {
  if (typeof val !== 'string') return val;
  return val.trim().replace(/[<>]/g, '').replace(/^[=+\-@\t\r]+/, '').slice(0, maxLen);
}

async function logAudit(conn, actor, actionType, targetRef, beforeState, afterState, ip) {
  const [lastRows] = await conn.query('SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1 FOR UPDATE');
  const prevHash = lastRows.length > 0 ? lastRows[0].entry_hash : '0'.repeat(64);
  const timestamp = new Date().toISOString();
  const payload = JSON.stringify({ prevHash, timestamp, actor: actor.actor_id, actionType, targetRef, beforeState, afterState });
  const entryHash = crypto.createHash('sha256').update(payload).digest('hex');

  await conn.query(
    `INSERT INTO audit_logs (actor_id, actor_name, actor_role, school_code, action_type, target_ref, before_state, after_state, ip_address, prev_hash, entry_hash)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [actor.actor_id, actor.full_name, actor.role, actor.school_code || null, actionType, targetRef || null,
     beforeState ? JSON.stringify(beforeState) : null, afterState ? JSON.stringify(afterState) : null, ip || null, prevHash, entryHash]
  );
}

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: { error: 'Too many login attempts. Please wait 15 minutes.' },
});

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
    if (!roles.includes(req.user.role)) return res.status(403).json({ error: 'Insufficient privileges' });
    next();
  };
}

app.get('/api/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'ok', service: 'BUSPP' });
  } catch (err) {
    res.status(500).json({ status: 'error', message: err.message });
  }
});

app.post('/api/auth/logout', (_req, res) => {
  res.clearCookie('buspp_session', { httpOnly: true, sameSite: 'strict' });
  res.json({ status: 'signed_out' });
});

app.post('/api/auth/login', loginLimiter, async (req, res) => {
  const staffId = sanitize(req.body.staff_id || '', 32).toUpperCase();
  const pin = String(req.body.pin || '');
  const conn = await pool.getConnection();
  try {
    const [rows] = await conn.query(
      'SELECT u.*, s.code AS school_code FROM users u LEFT JOIN schools s ON u.school_id = s.id WHERE u.staff_id = ?',
      [staffId]
    );
    if (!rows.length) return res.status(401).json({ error: 'Invalid Staff ID or PIN' });
    const user = rows[0];
    if (user.locked_until && new Date(user.locked_until) > new Date()) {
      return res.status(423).json({ error: 'Account temporarily locked due to failed attempts' });
    }
    const valid = await bcrypt.compare(pin + PIN_PEPPER, user.pin_hash);
    if (!valid) {
      const attempts = user.failed_attempts + 1;
      const lockUntil = attempts >= 5 ? new Date(Date.now() + 15 * 60 * 1000) : null;
      await conn.query('UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?', [attempts, lockUntil, user.id]);
      return res.status(401).json({ error: `Invalid Staff ID or PIN (${attempts}/5)` });
    }
    await conn.query('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?', [user.id]);
    const payload = { id: user.id, actor_id: user.staff_id, full_name: user.full_name, role: user.role, school_id: user.school_id, school_code: user.school_code };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '8h' });
    res.cookie('buspp_session', token, { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict', maxAge: 8 * 60 * 60 * 1000 });
    await conn.beginTransaction();
    await logAudit(conn, payload, 'STAFF_LOGIN', user.staff_id, null, { success: true }, req.ip);
    await conn.commit();
    res.json({ user: payload, must_change_pin: Boolean(user.must_change_pin) });
  } finally { conn.release(); }
});

app.post('/api/student/login', loginLimiter, async (req, res) => {
  const matricNo = sanitize(req.body.matric_no || '', 32).toUpperCase();
  const pin = String(req.body.pin || '');
  const conn = await pool.getConnection();
  try {
    const [rows] = await conn.query(
      'SELECT st.*, s.code AS school_code, d.code AS dept_code FROM students st JOIN schools s ON st.school_id = s.id JOIN departments d ON st.department_id = d.id WHERE st.matric_no = ?',
      [matricNo]
    );
    if (!rows.length) return res.status(401).json({ error: 'Invalid Matric No or PIN' });
    const student = rows[0];
    if (student.locked_until && new Date(student.locked_until) > new Date()) {
      return res.status(423).json({ error: 'Account locked. Ask your Coordinator to reset your PIN.' });
    }
    const valid = await bcrypt.compare(pin + PIN_PEPPER, student.pin_hash);
    if (!valid) {
      const attempts = student.failed_attempts + 1;
      const lockUntil = attempts >= 5 ? new Date(Date.now() + 15 * 60 * 1000) : null;
      await conn.query('UPDATE students SET failed_attempts = ?, locked_until = ? WHERE id = ?', [attempts, lockUntil, student.id]);
      return res.status(401).json({ error: `Invalid Matric No or PIN (${attempts}/5)` });
    }
    await conn.query('UPDATE students SET failed_attempts = 0, locked_until = NULL WHERE id = ?', [student.id]);
    const payload = { id: student.id, actor_id: student.matric_no, full_name: student.full_name, role: 'STUDENT', school_id: student.school_id, school_code: student.school_code, department_id: student.department_id, group_id: student.group_id };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '8h' });
    res.cookie('buspp_session', token, { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict', maxAge: 8 * 60 * 60 * 1000 });
    await conn.beginTransaction();
    await logAudit(conn, payload, 'STUDENT_LOGIN', student.matric_no, null, { success: true }, req.ip);
    await conn.commit();
    res.json({ student: payload, must_change_pin: Boolean(student.must_change_pin) });
  } finally { conn.release(); }
});

app.get('/api/student/profile', requireAuth, requireRole('STUDENT'), async (req, res) => {
  const conn = await pool.getConnection();
  try {
    const [stuRows] = await conn.query(
      'SELECT st.id, st.matric_no, st.full_name, st.email, st.phone, st.group_id, s.name AS school_name, s.code AS school_code, d.name AS dept_name, d.code AS dept_code FROM students st JOIN schools s ON st.school_id = s.id JOIN departments d ON st.department_id = d.id WHERE st.id = ?',
      [req.user.id]
    );
    if (!stuRows.length) return res.status(404).json({ error: 'Student not found' });
    const student = stuRows[0];
    if (!student.group_id) return res.json({ student, group: null, supervisor: null, groupmates: [], grades: null });

    const [grpRows] = await conn.query(
      'SELECT id, group_code, project_title, supervisor_id, has_external_examiner, external_score, proposal_venue, proposal_slot, proposal_status, final_venue, final_slot, final_status FROM project_groups WHERE id = ?',
      [student.group_id]
    );
    const group = grpRows[0];
    const [supRows] = await conn.query('SELECT full_name, email, office_hours FROM users WHERE id = ?', [group.supervisor_id]);
    const [mates] = await conn.query('SELECT matric_no, full_name, email, phone FROM students WHERE group_id = ? AND id <> ?', [group.id, student.id]);
    const [stageRows] = await conn.query('SELECT stage, ROUND(AVG(total_score), 1) AS avg_score FROM scores WHERE group_id = ? GROUP BY stage', [group.id]);

    const stageMap = {};
    stageRows.forEach((r) => { stageMap[r.stage] = Number(r.avg_score); });
    const hasExt = Boolean(group.has_external_examiner);
    const weights = hasExt ? { proposal: 30, final: 50, external: 20 } : { proposal: 30, final: 70, external: 0 };
    const proposalScore = stageMap.PROPOSAL ?? null;
    const finalScore = stageMap.FINAL ?? null;
    const externalScore = hasExt && group.external_score !== null ? Number(group.external_score) : null;

    let earned = 0;
    if (proposalScore !== null) earned += proposalScore * (weights.proposal / 100);
    if (finalScore !== null) earned += finalScore * (weights.final / 100);
    if (hasExt && externalScore !== null) earned += externalScore * (weights.external / 100);
    earned = Math.round(earned * 10) / 10;

    const isFinalized = proposalScore !== null && finalScore !== null && (!hasExt || externalScore !== null);
    const letter = earned >= 70 ? 'A' : earned >= 60 ? 'B' : earned >= 50 ? 'C' : earned >= 45 ? 'D' : earned > 0 ? 'F' : '—';
    const standing = !isFinalized ? 'IN PROGRESS' : earned >= 45 ? 'PASS' : 'FAIL';

    res.json({
      student,
      group: {
        group_code: group.group_code,
        project_title: group.project_title,
        schedules: [
          { stage: 'Proposal', venue: group.proposal_venue, slot: group.proposal_slot, status: group.proposal_status },
          { stage: 'Final', venue: group.final_venue, slot: group.final_slot, status: group.final_status },
        ],
      },
      supervisor: supRows[0] || null,
      groupmates: mates,
      grades: { hasExt, weights, proposalScore, finalScore, externalScore, earned, isFinalized, letter, standing },
    });
  } finally { conn.release(); }
});

app.put('/api/student/contact', requireAuth, requireRole('STUDENT'), async (req, res) => {
  const email = sanitize(req.body.email || '', 150);
  const phone = String(req.body.phone || '').replace(/[^0-9+\-\s]/g, '').trim().slice(0, 30);
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [prev] = await conn.query('SELECT email, phone FROM students WHERE id = ?', [req.user.id]);
    await conn.query('UPDATE students SET email = ?, phone = ? WHERE id = ?', [email, phone, req.user.id]);
    await logAudit(conn, req.user, 'STUDENT_CONTACT_UPDATED', req.user.actor_id, prev[0] || null, { email, phone }, req.ip);
    await conn.commit();
    res.json({ status: 'updated', email, phone });
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ error: err.message });
  } finally { conn.release(); }
});

app.put('/api/student/pin', requireAuth, requireRole('STUDENT'), async (req, res) => {
  const currentPin = String(req.body.current_pin || '');
  const newPin = String(req.body.new_pin || '');
  if (!/^\d{6}$/.test(newPin)) return res.status(400).json({ error: 'New PIN must be exactly 6 digits' });
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows] = await conn.query('SELECT pin_hash FROM students WHERE id = ?', [req.user.id]);
    const valid = await bcrypt.compare(currentPin + PIN_PEPPER, rows[0].pin_hash);
    if (!valid) { await conn.rollback(); return res.status(401).json({ error: 'Current PIN is incorrect' }); }
    const newHash = await bcrypt.hash(newPin + PIN_PEPPER, 12);
    await conn.query('UPDATE students SET pin_hash = ?, must_change_pin = 0 WHERE id = ?', [newHash, req.user.id]);
    await logAudit(conn, req.user, 'STUDENT_PIN_CHANGED_SELF', req.user.actor_id, null, { updated: true }, req.ip);
    await conn.commit();
    res.json({ status: 'pin_updated' });
  } finally { conn.release(); }
});

app.get('/api/audit', requireAuth, requireRole('SUPER_ADMIN', 'COORDINATOR'), async (req, res) => {
  const params = [];
  let query = 'SELECT * FROM audit_logs';
  if (req.user.role === 'COORDINATOR') { query += ' WHERE school_code = ?'; params.push(req.user.school_code); }
  query += ' ORDER BY id DESC LIMIT 200';
  const [rows] = await pool.query(query, params);
  res.json(rows);
});

app.listen(PORT, () => console.log(`BUSPP running on port ${PORT}`));
