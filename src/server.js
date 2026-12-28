/**
 * server.js — Intentionally vulnerable demo app
 * Uses outdated packages so Dependabot generates alerts.
 *
 * WHY each import matters for the harness:
 * - lodash    → CVE-2021-23337 (Prototype Pollution) — triage checks reachability of _.template()
 * - express   → CVE-2024-29041 (Open Redirect) — triage sees it's the main framework = reachable
 * - jsonwebtoken → CVE-2022-23529 (Insecure Key) — triage checks if jwt.verify() is called
 * - axios     → CVE-2023-45857 (SSRF) — triage checks if user input flows into axios.get()
 */

const express = require('express');
const _ = require('lodash');
const jwt = require('jsonwebtoken');
const axios = require('axios');

const app = express();
app.use(express.json());

// --- Route 1: Uses lodash _.template (reachable! triggers CVE-2021-23337) ---
app.get('/greet', (req, res) => {
  const name = req.query.name || 'World';
  // VULNERABLE: lodash template with user input
  const compiled = _.template('Hello, <%= name %>!');
  res.send(compiled({ name }));
});

// --- Route 2: Uses jsonwebtoken (reachable! triggers CVE-2022-23529) ---
app.post('/login', (req, res) => {
  const { username, password } = req.body;
  // VULNERABLE: weak secret, old jwt version
  const token = jwt.sign({ user: username }, 'hardcoded-secret-key', { expiresIn: '1h' });
  res.json({ token });
});

app.get('/verify', (req, res) => {
  const token = req.headers.authorization;
  try {
    const decoded = jwt.verify(token, 'hardcoded-secret-key');
    res.json({ valid: true, user: decoded.user });
  } catch (e) {
    res.status(401).json({ valid: false });
  }
});

// --- Route 3: Uses axios with user-controlled URL (reachable! triggers CVE-2023-45857) ---
app.get('/fetch-url', async (req, res) => {
  const url = req.query.url;
  if (!url) return res.status(400).send('Missing url param');
  try {
    // VULNERABLE: user-controlled URL passed to axios (SSRF risk)
    const response = await axios.get(url);
    res.json({ status: response.status, data: response.data });
  } catch (e) {
    res.status(500).send('Fetch failed');
  }
});

// --- Route 4: Health check (no vulnerability, just a baseline) ---
app.get('/health', (req, res) => {
  res.json({ status: 'ok', uptime: process.uptime() });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Demo app running on port ${PORT}`);
});
