require('dotenv').config();
const express    = require('express');
const nodemailer = require('nodemailer');
const rateLimit  = require('express-rate-limit');
const bcrypt     = require('bcryptjs');
const crypto     = require('crypto');
const fs         = require('fs');
const path       = require('path');

const app = express();
app.use(express.json());
app.use(express.static(__dirname));

// Settings opgeslagen in een bestand (persists buiten de container via volume)
const SETTINGS_FILE = path.join(__dirname, 'data', 'settings.json');
fs.mkdirSync(path.dirname(SETTINGS_FILE), { recursive: true });

function readSettings() {
  try { return JSON.parse(fs.readFileSync(SETTINGS_FILE, 'utf8')); }
  catch { return { to_email: '', recipient_name: '' }; }
}
function writeSettings(data) {
  fs.writeFileSync(SETTINGS_FILE, JSON.stringify(data, null, 2));
}

// Sessie tokens in geheugen (vervallen na 8 uur)
const sessions = new Set();

function requireAuth(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token || !sessions.has(token)) {
    return res.status(401).json({ error: 'Niet geautoriseerd.' });
  }
  next();
}

// Rate limiter: max 10 inlogpogingen per 15 min
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: { error: 'Te veel inlogpogingen. Probeer over 15 minuten opnieuw.' }
});

// Rate limiter: max 10 mails per 15 min
const sendLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: { error: 'Te veel verzoeken. Probeer het later opnieuw.' }
});

// POST /auth — wachtwoord wordt vergeleken met bcrypt hash uit .env
app.post('/auth', authLimiter, async (req, res) => {
  if (!process.env.ADMIN_PASSWORD) {
    return res.status(500).json({ error: 'ADMIN_PASSWORD niet ingesteld op de server.' });
  }
  try {
    const match = await bcrypt.compare(req.body.password || '', process.env.ADMIN_PASSWORD);
    if (match) {
      const token = crypto.randomBytes(32).toString('hex');
      sessions.add(token);
      setTimeout(() => sessions.delete(token), 8 * 60 * 60 * 1000);
      res.json({ token });
    } else {
      res.status(401).json({ error: 'Onjuist wachtwoord. Probeer opnieuw.' });
    }
  } catch {
    res.status(500).json({ error: 'ADMIN_PASSWORD is geen geldige bcrypt hash. Genereer een nieuwe met: node hash-password.js' });
  }
});

// GET /settings — beveiligd
app.get('/settings', requireAuth, (req, res) => {
  res.json(readSettings());
});

// POST /settings — beveiligd
app.post('/settings', requireAuth, (req, res) => {
  const { to_email, recipient_name } = req.body;
  writeSettings({ to_email: to_email || '', recipient_name: recipient_name || '' });
  res.json({ ok: true });
});

// POST /send — Gmail credentials komen van de server (.env), nooit van de browser
app.post('/send', sendLimiter, async (req, res) => {
  const { sender_name, date_type, activity_location, restaurant, date, time } = req.body;

  if (!process.env.GMAIL_USER || !process.env.GMAIL_PASS) {
    return res.status(500).json({ error: 'GMAIL_USER / GMAIL_PASS niet ingesteld op de server.' });
  }

  const { to_email, recipient_name } = readSettings();
  if (!to_email) {
    return res.status(400).json({ error: 'Ontvanger niet ingesteld. Ga naar ⚙️.' });
  }

  const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: { user: process.env.GMAIL_USER, pass: process.env.GMAIL_PASS },
  });

  const greeting = recipient_name ? `Hé ${recipient_name}!` : 'Hé!';
  const subject  = `💌 ${sender_name} vraagt je mee op een date!`;

  const text =
    `${greeting}\n\n${sender_name} vraagt je mee op een date!\n\n` +
    `📍 Uitje: ${date_type}\n` +
    (activity_location ? `🗺️ Locatie: ${activity_location}\n` : '') +
    (restaurant ? `🏠 Restaurant: ${restaurant}\n` : '') +
    `📅 Datum: ${date}\n⏰ Tijd: ${time}\n\nZeg maar ja! 🥰`;

  const html = `
    <div style="font-family:Georgia,serif;max-width:480px;margin:auto;background:#fdf6f0;border-radius:20px;padding:40px 36px;text-align:center;color:#5c3a2e;">
      <div style="font-size:3rem;margin-bottom:16px">💌</div>
      ${recipient_name ? `<p style="color:#b07a70;font-style:italic;margin:0 0 8px">Hé ${recipient_name}!</p>` : ''}
      <h1 style="font-size:1.6rem;color:#e05c7a;margin:0 0 8px">${sender_name} vraagt je mee op een date!</h1>
      <div style="background:white;border-radius:14px;padding:20px 24px;text-align:left;border-left:4px solid #f2a7b0;margin:24px 0;line-height:2;font-size:1rem;">
        <div>📍 <strong>Uitje:</strong> ${date_type}</div>
        ${activity_location ? `<div>🗺️ <strong>Locatie:</strong> ${activity_location}</div>` : ''}
        ${restaurant ? `<div>🏠 <strong>Restaurant:</strong> ${restaurant}</div>` : ''}
        <div>📅 <strong>Datum:</strong> ${date}</div>
        <div>⏰ <strong>Tijd:</strong> ${time}</div>
      </div>
      <p style="color:#b07a70;font-style:italic;margin:0">Zeg maar ja! 🥰</p>
    </div>`;

  try {
    await transporter.sendMail({ from: process.env.GMAIL_USER, to: to_email, subject, text, html });
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server draait op http://localhost:${PORT}`));
