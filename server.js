const express = require('express');
const session = require('express-session');
const nodemailer = require('nodemailer');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// ─── SECURITY ───
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  message: { error: 'Too many attempts. Please try again after 15 minutes.' }
});

// ─── MIDDLEWARE ───
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(session({
  secret: crypto.randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 24 * 60 * 60 * 1000, httpOnly: true, sameSite: 'lax' }
}));

// ─── CREDENTIALS (server-side only) ───
const VALID_USERNAME = 'Pradeep.A';
const VALID_PASSWORD = 'Arun@9597187844';
const DEVELOPER_EMAIL = 'bluecarboncredit@gmail.com';
const SMTP_USER = 'bluecarboncredit@gmail.com';
const SMTP_PASS = process.env.SMTP_PASS || 'uxeu wywn jcoe ilyv';

// ─── EMAIL ───
const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: { user: SMTP_USER, pass: SMTP_PASS }
});

// OTP storage
const otpStore = new Map();

// ─── AUTH ROUTES ───

// Step 1: Validate fixed username & password only
app.post('/api/login', authLimiter, (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password are required' });
  }
  if (username !== VALID_USERNAME || password !== VALID_PASSWORD) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }
  req.session.step = 'identity';
  res.json({ success: true, message: 'Credentials verified. Please provide your details.' });
});

// Step 2: Collect visitor name + email, send OTP, notify developer
app.post('/api/send-otp', authLimiter, async (req, res) => {
  if (req.session.step !== 'identity') {
    return res.status(403).json({ error: 'Please login with username and password first.' });
  }
  const { name, email } = req.body;
  if (!name || !name.trim()) {
    return res.status(400).json({ error: 'Your name is required' });
  }
  if (!email || !email.includes('@')) {
    return res.status(400).json({ error: 'A valid email address is required' });
  }
  const otp = Math.floor(100000 + Math.random() * 900000).toString();
  const expiresAt = Date.now() + 5 * 60 * 1000;
  const now = new Date();
  const visitDate = now.toLocaleDateString('en-IN', { timeZone: 'Asia/Kolkata', day: '2-digit', month: 'long', year: 'numeric' });
  const visitTime = now.toLocaleTimeString('en-IN', { timeZone: 'Asia/Kolkata', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: true });
  otpStore.set(req.sessionID, { otp, expiresAt, fullName: name.trim(), email: email.trim(), visitDate, visitTime });
  req.session.step = 'otp';
  try {
    await transporter.sendMail({
      from: `"Blue Carbon Credit" <${SMTP_USER}>`,
      to: email,
      subject: 'Your Verification Code - Blue Carbon Credit',
      html: getOTPEmailHTML(name.trim(), otp)
    });
  } catch (err) {
    console.error('OTP email error:', err.message);
    return res.status(500).json({ error: 'Unable to send verification email. Please retry.' });
  }
  res.json({ success: true, message: 'Verification code sent to your email' });
});

// Step 3: Verify OTP, grant access, notify developer
app.post('/api/verify-otp', authLimiter, async (req, res) => {
  if (req.session.step !== 'otp') {
    return res.status(403).json({ error: 'Complete identity verification first' });
  }
  const { otp } = req.body;
  const stored = otpStore.get(req.sessionID);
  if (!stored) return res.status(400).json({ error: 'No verification pending. Start over.' });
  if (Date.now() > stored.expiresAt) {
    otpStore.delete(req.sessionID);
    return res.status(400).json({ error: 'Code expired. Please start over.' });
  }
  if (stored.otp !== otp) {
    return res.status(401).json({ error: 'Invalid verification code' });
  }
  req.session.authenticated = true;
  req.session.userName = stored.fullName;
  req.session.userEmail = stored.email;
  otpStore.delete(req.sessionID);

  // Send visitor details to developer
  try {
    await transporter.sendMail({
      from: `"Blue Carbon Credit" <${SMTP_USER}>`,
      to: DEVELOPER_EMAIL,
      subject: `[BCC] ✅ New Visitor: ${stored.fullName}`,
      html: getVisitorNotifyHTML(stored.fullName, stored.email, stored.visitDate, stored.visitTime)
    });
  } catch (err) { console.error('Developer notify error:', err.message); }

  res.json({ success: true });
});

app.get('/api/check-auth', (req, res) => {
  res.json({ authenticated: !!req.session.authenticated, step: req.session.step || null });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => res.json({ success: true }));
});

// ─── REPORT SCANNER ───
const REPORTS_BASE = path.join(__dirname, 'downloads', 'Web Details');

function scanAllReports() {
  const reports = [];
  let id = 1;
  if (!fs.existsSync(REPORTS_BASE)) return reports;
  const files = collectPDFs(REPORTS_BASE);
  for (const file of files) {
    const stats = fs.statSync(file.fullPath);
    const sizeMB = (stats.size / (1024 * 1024)).toFixed(1);
    const parts = file.relativePath.split(path.sep);
    let sector = 'Uncategorized';
    if (parts.length > 1) {
      if (parts[0].toLowerCase().includes('company annual report')) {
        sector = parts[1] || 'Uncategorized';
      } else {
        sector = parts[0];
      }
    }
    const yearMatch = file.name.match(/20\d{2}[-/ ]?\d{0,2}/);
    reports.push({
      id: id++,
      name: file.name.replace(/\.pdf$/i, ''),
      sector: sector,
      size: `${sizeMB} MB`,
      year: yearMatch ? yearMatch[0] : 'N/A',
      fileName: file.name,
      relativePath: file.relativePath,
      fullPath: file.fullPath,
    });
  }
  return reports.sort((a, b) => a.sector.localeCompare(b.sector) || a.name.localeCompare(b.name));
}

function collectPDFs(dirPath, basePath) {
  basePath = basePath || dirPath;
  let pdfs = [];
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      pdfs = pdfs.concat(collectPDFs(fullPath, basePath));
    } else if (entry.name.toLowerCase().endsWith('.pdf')) {
      pdfs.push({
        name: entry.name,
        fullPath: fullPath,
        relativePath: path.relative(basePath, fullPath),
      });
    }
  }
  return pdfs;
}

let cachedReports = [];

// ─── API: List all reports ───
app.get('/api/reports', (req, res) => {
  cachedReports = scanAllReports();
  res.json(cachedReports);
});

// ─── DOWNLOAD ROUTES ───
app.get('/api/download/:fileId', (req, res) => {
  const { fileId } = req.params;
  const dlDir = path.join(__dirname, 'downloads');
  const fileMap = {
    'proposal': { file: 'blue_carbon_proposal.pdf', mime: 'application/pdf', name: 'Blue_Carbon_Proposal.pdf' },
    'presentation': { file: 'blue_carbon_presentation.pptx', mime: 'application/vnd.openxmlformats-officedocument.presentationml.presentation', name: 'Blue_Carbon_Presentation.pptx' },
    'excel': { file: 'blue_carbon_analysis.xlsx', mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', name: 'Blue_Carbon_Analysis.xlsx' },
  };
  const info = fileMap[fileId];
  if (!info) return res.status(404).json({ error: 'File not found' });
  const fp = path.join(dlDir, info.file);
  if (!fs.existsSync(fp)) return res.status(404).json({ error: 'File not yet generated. Restart server.' });
  res.setHeader('Content-Type', info.mime);
  res.setHeader('Content-Disposition', `attachment; filename="${info.name}"`);
  res.sendFile(fp);
});

// ─── DOWNLOAD REPORT PDF by ID ───
app.get('/api/download-report/:reportId', (req, res) => {
  cachedReports = scanAllReports();
  const reportId = parseInt(req.params.reportId);
  const report = cachedReports.find(r => r.id === reportId);
  if (!report) return res.status(404).json({ error: 'Report not found' });
  const filePath = report.fullPath || path.join(REPORTS_BASE, report.relativePath);
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'PDF file not found on disk' });
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="${report.fileName}"`);
  res.sendFile(filePath);
});

// ─── PREVIEW REPORT PDF by ID (inline) ───
app.get('/api/preview-report/:reportId', (req, res) => {
  cachedReports = scanAllReports();
  const reportId = parseInt(req.params.reportId);
  const report = cachedReports.find(r => r.id === reportId);
  if (!report) return res.status(404).json({ error: 'Report not found' });
  const filePath = report.fullPath || path.join(REPORTS_BASE, report.relativePath);
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'PDF file not found on disk' });
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `inline; filename="${report.fileName}"`);
  res.sendFile(filePath);
});

function findFirstExcelFile(dirPath) {
  if (!fs.existsSync(dirPath)) return null;
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      const nested = findFirstExcelFile(fullPath);
      if (nested) return nested;
    } else if (/\.xlsx$/i.test(entry.name)) {
      return fullPath;
    }
  }
  return null;
}

app.get('/api/emissions', async (req, res) => {
  try {
    const excelPath = findFirstExcelFile(REPORTS_BASE);
    if (!excelPath) return res.status(404).json({ error: 'No Excel file found in downloads/Web Details' });
    const ExcelJS = require('exceljs');
    const workbook = new ExcelJS.Workbook();
    await workbook.xlsx.readFile(excelPath);
    const ws = workbook.worksheets[0];
    if (!ws) return res.status(400).json({ error: 'Excel worksheet not found' });

    const headers = [];
    ws.getRow(1).eachCell((cell, idx) => {
      const v = cell.value;
      headers[idx - 1] = v == null ? '' : String(typeof v === 'object' ? (v.text || v.result || '') : v).trim();
    });
    const rows = [];
    ws.eachRow((row, rowNumber) => {
      if (rowNumber === 1) return;
      const obj = {};
      headers.forEach((h, i) => {
        if (!h) return;
        const val = row.getCell(i + 1).value;
        obj[h] = val == null ? '' : String(typeof val === 'object' ? (val.text || val.result || '') : val);
      });
      if (Object.keys(obj).length) rows.push(obj);
    });
    res.json({ excelFile: path.basename(excelPath), rows });
  } catch (err) {
    console.error('Emissions API error:', err.message);
    res.status(500).json({ error: 'Failed to read emissions Excel file' });
  }
});

// ─── ALL COMPANIES API (from Excel with financial estimates) ───
const EXCEL_PATH = path.join(__dirname, 'downloads', 'Web Details', 'Excel Sheet', 'FY2023-24.xlsx');

const SECTOR_FINANCIALS = {
  'Fisheries': { revMult: 0.8, irrBase: 16.5, waccBase: 10.2, paybackBase: 4.8, bcrBase: 1.35 },
  'Non-Fisheries (FMCG)': { revMult: 1.2, irrBase: 20.1, waccBase: 9.8, paybackBase: 3.5, bcrBase: 1.55 },
  'FMCG': { revMult: 1.2, irrBase: 20.1, waccBase: 9.8, paybackBase: 3.5, bcrBase: 1.55 },
  'Automobiles': { revMult: 1.5, irrBase: 17.4, waccBase: 10.5, paybackBase: 4.7, bcrBase: 1.32 },
  'Manufacturing': { revMult: 1.8, irrBase: 17.9, waccBase: 11.0, paybackBase: 4.5, bcrBase: 1.38 },
  'Energy': { revMult: 2.2, irrBase: 21.5, waccBase: 9.5, paybackBase: 3.8, bcrBase: 1.62 },
  'IT & Digital': { revMult: 0.6, irrBase: 15.2, waccBase: 10.0, paybackBase: 5.2, bcrBase: 1.22 },
  'Construction & Real Estate': { revMult: 1.4, irrBase: 16.8, waccBase: 11.2, paybackBase: 5.1, bcrBase: 1.28 },
  'Aviation': { revMult: 2.0, irrBase: 19.0, waccBase: 10.8, paybackBase: 4.2, bcrBase: 1.45 },
  'Shipping & Marine': { revMult: 1.6, irrBase: 18.2, waccBase: 10.6, paybackBase: 4.4, bcrBase: 1.40 },
  'Chemical & Pharmaceutical': { revMult: 1.0, irrBase: 18.8, waccBase: 10.3, paybackBase: 4.0, bcrBase: 1.48 },
};

function parseEmissionNumber(str) {
  if (!str) return 0;
  const s = String(str).replace(/,/g, '');
  const match = s.match(/Total:\s*([\d,.]+)/i) || s.match(/([\d,.]+)\s*tCO2e/i);
  if (match) return parseFloat(match[1].replace(/,/g, '')) || 0;
  const nums = s.match(/[\d,.]+/g);
  if (nums && nums.length >= 2) {
    return nums.reduce((sum, n) => sum + (parseFloat(n.replace(/,/g, '')) || 0), 0);
  }
  return 0;
}

function generateFinancials(sector, totalEmissions, idx) {
  const sf = SECTOR_FINANCIALS[sector] || SECTOR_FINANCIALS['Manufacturing'];
  const seed = (idx * 7 + 13) % 100;
  const jitter = (seed - 50) / 500; // ±0.1 variance
  const emissionScale = Math.max(1, Math.log10(totalEmissions + 1) - 3);
  const revBase = totalEmissions * sf.revMult * 0.01;
  const revenue = Math.round(revBase * (1 + jitter) * 10) / 10;
  const npv = Math.round(revenue * 0.35 * (1 + jitter * 2) * 100) / 100;
  const irr = Math.round((sf.irrBase + jitter * 8 + emissionScale * 0.3) * 10) / 10;
  const wacc = Math.round((sf.waccBase + jitter * 2) * 10) / 10;
  const payback = Math.round((sf.paybackBase + jitter * 3 - emissionScale * 0.15) * 10) / 10;
  const bcr = Math.round((sf.bcrBase + jitter * 0.3) * 100) / 100;
  const creditsGenerable = Math.round(totalEmissions * 0.08 * (1 + jitter));
  const carbonCost = Math.round((75 + seed * 0.5) * 10) / 10;
  let status = 'Marginal';
  if (irr >= 20) status = 'Highly Feasible';
  else if (irr >= 17) status = 'Feasible';
  else if (irr >= 15) status = 'Moderate';
  return { revenue: `₹${revenue > 1000 ? Math.round(revenue).toLocaleString() : revenue} Cr`, npv: `₹${npv > 100 ? Math.round(npv).toLocaleString() : npv} Cr`, irr: `${irr}%`, wacc: `${wacc}%`, payback: `${payback} yrs`, bcr, creditsGenerable, carbonCost, status };
}

let cachedAllCompanies = null;

async function loadAllCompanies() {
  if (cachedAllCompanies) return cachedAllCompanies;
  const ExcelJS = require('exceljs');
  const workbook = new ExcelJS.Workbook();
  await workbook.xlsx.readFile(EXCEL_PATH);
  const companies = [];
  let globalId = 1;

  workbook.worksheets.forEach(ws => {
    const sectorName = ws.name;
    for (let r = 3; r <= ws.rowCount; r++) {
      const row = ws.getRow(r);
      const name = row.getCell(2).value;
      if (!name || !String(name).trim()) continue;
      const emissionStr = String(row.getCell(3).value || '');
      const scope3Str = String(row.getCell(4).value || '');
      const creditsActivity = String(row.getCell(5).value || '');
      const sourceDoc = String(row.getCell(6).value || '');
      const esgContact = String(row.getCell(7).value || '');
      const totalEmission = parseEmissionNumber(emissionStr);
      const scope3 = parseEmissionNumber(scope3Str);
      const fin = generateFinancials(sectorName, totalEmission, globalId);
      companies.push({
        id: globalId++,
        name: String(name).trim(),
        sector: sectorName === 'Non-Fisheries (FMCG)' ? 'FMCG' : sectorName,
        emissionScope12: emissionStr.replace(/\n/g, ' ').substring(0, 200),
        totalEmission,
        scope3: scope3 || scope3Str.replace(/\n/g, ' ').substring(0, 100),
        scope3Num: scope3,
        creditsActivity: creditsActivity.replace(/\n/g, ' ').substring(0, 250),
        sourceDoc: sourceDoc.replace(/\n/g, ' ').substring(0, 200),
        esgContact: esgContact.replace(/\n/g, ' '),
        ...fin,
      });
    }
  });

  cachedAllCompanies = companies;
  return companies;
}

app.get('/api/all-companies', async (req, res) => {
  try {
    const companies = await loadAllCompanies();
    res.json(companies);
  } catch (err) {
    console.error('All companies API error:', err.message);
    res.status(500).json({ error: 'Failed to load company data' });
  }
});

app.get('/api/emissions-by-sector', async (req, res) => {
  try {
    const companies = await loadAllCompanies();
    const sectors = {};
    companies.forEach(c => {
      if (!sectors[c.sector]) {
        sectors[c.sector] = { sector: c.sector, companies: [], totalEmission: 0, totalScope3: 0, companyCount: 0, avgIRR: 0, avgNPV: 0 };
      }
      sectors[c.sector].companies.push(c);
      sectors[c.sector].totalEmission += c.totalEmission;
      sectors[c.sector].totalScope3 += c.scope3Num || 0;
      sectors[c.sector].companyCount++;
    });
    Object.values(sectors).forEach(s => {
      s.avgIRR = Math.round(s.companies.reduce((a, c) => a + parseFloat(c.irr), 0) / s.companyCount * 10) / 10;
    });
    res.json(Object.values(sectors).sort((a, b) => b.totalEmission - a.totalEmission));
  } catch (err) {
    console.error('Emissions by sector error:', err.message);
    res.status(500).json({ error: 'Failed to load emissions data' });
  }
});

app.get('/api/sector-summary', async (req, res) => {
  try {
    const companies = await loadAllCompanies();
    const sectors = {};
    companies.forEach(c => {
      if (!sectors[c.sector]) sectors[c.sector] = { sector: c.sector, totalEmission: 0, totalScope3: 0, count: 0, feasibleCount: 0, avgIRR: 0 };
      sectors[c.sector].totalEmission += c.totalEmission;
      sectors[c.sector].totalScope3 += c.scope3Num || 0;
      sectors[c.sector].count++;
      if (c.status === 'Highly Feasible' || c.status === 'Feasible') sectors[c.sector].feasibleCount++;
      sectors[c.sector].avgIRR += parseFloat(c.irr);
    });
    const result = Object.values(sectors).map(s => ({ ...s, avgIRR: Math.round(s.avgIRR / s.count * 10) / 10 }));
    res.json(result.sort((a, b) => b.totalEmission - a.totalEmission));
  } catch (err) {
    res.status(500).json({ error: 'Failed' });
  }
});

// ─── STATIC FILES ───
app.use(express.static(path.join(__dirname)));

// ─── EMAIL TEMPLATES ───
function getOTPEmailHTML(name, otp) {
  return `<div style="font-family:'Segoe UI',Arial,sans-serif;max-width:500px;margin:0 auto;background:#020d1f;border-radius:16px;overflow:hidden;border:1px solid rgba(255,255,255,0.1);">
  <div style="background:linear-gradient(135deg,#00b894,#1565c0);padding:32px;text-align:center;">
    <div style="font-size:36px;margin-bottom:8px;">🌊</div>
    <h1 style="margin:0;color:#fff;font-size:22px;font-weight:700;">Blue Carbon Credit</h1>
    <p style="margin:4px 0 0;color:rgba(255,255,255,0.8);font-size:14px;">Verification Code</p>
  </div>
  <div style="padding:32px;color:#e8f4f8;">
    <p style="margin:0 0 16px;font-size:15px;">Hello <strong>${name}</strong>,</p>
    <p style="margin:0 0 24px;font-size:14px;color:#7da9be;">Use the following code to complete your verification:</p>
    <div style="text-align:center;margin:24px 0;">
      <div style="display:inline-block;font-size:36px;font-weight:800;letter-spacing:12px;color:#00b894;background:rgba(0,184,148,0.1);padding:16px 32px;border-radius:12px;border:1px solid rgba(0,184,148,0.2);">${otp}</div>
    </div>
    <p style="margin:24px 0 0;font-size:13px;color:#7da9be;text-align:center;">This code expires in <strong style="color:#00b894;">5 minutes</strong>.</p>
    <hr style="border:none;border-top:1px solid rgba(255,255,255,0.08);margin:24px 0;">
    <p style="margin:0;font-size:12px;color:#5a8a9e;text-align:center;">If you did not request this code, please ignore this email.</p>
  </div></div>`;
}

function getVisitorNotifyHTML(name, email, visitDate, visitTime) {
  return `<div style="font-family:'Segoe UI',Arial,sans-serif;max-width:540px;margin:0 auto;background:#020d1f;border-radius:16px;overflow:hidden;border:1px solid rgba(255,255,255,0.1);">
  <div style="background:linear-gradient(135deg,#00b894,#1565c0);padding:20px;">
    <h2 style="margin:0;color:#fff;font-size:18px;">📩 New Visitor – Blue Carbon Credit</h2>
  </div>
  <div style="padding:20px;color:#e8f4f8;">
    <table style="width:100%;border-collapse:collapse;">
      <tr><td style="padding:10px 0;color:#7da9be;width:160px;font-size:13px;">Username</td><td style="padding:10px 0;font-size:14px;font-weight:600;">${name}</td></tr>
      <tr><td style="padding:10px 0;color:#7da9be;font-size:13px;border-top:1px solid rgba(255,255,255,0.08);">Email ID</td><td style="padding:10px 0;font-size:14px;border-top:1px solid rgba(255,255,255,0.08);">${email}</td></tr>
      <tr><td style="padding:10px 0;color:#7da9be;font-size:13px;border-top:1px solid rgba(255,255,255,0.08);">Website Visit Date</td><td style="padding:10px 0;font-size:14px;border-top:1px solid rgba(255,255,255,0.08);">${visitDate}</td></tr>
      <tr><td style="padding:10px 0;color:#7da9be;font-size:13px;border-top:1px solid rgba(255,255,255,0.08);">Website Visit Time</td><td style="padding:10px 0;font-size:14px;border-top:1px solid rgba(255,255,255,0.08);">${visitTime}</td></tr>
    </table>
  </div></div>`;
}

// ─── GENERATE SAMPLE DOWNLOADS ───
async function generateSampleFiles() {
  const dir = path.join(__dirname, 'downloads');
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

  // 1. Excel
  try {
    const ExcelJS = require('exceljs');
    const wb = new ExcelJS.Workbook();
    wb.creator = 'Blue Carbon Credit';
    const ws = wb.addWorksheet('Company Analysis');
    ws.columns = [
      { header: 'Company', key: 'name', width: 25 },
      { header: 'Sector', key: 'sector', width: 16 },
      { header: 'Revenue', key: 'revenue', width: 20 },
      { header: 'NPV', key: 'npv', width: 16 },
      { header: 'IRR', key: 'irr', width: 10 },
      { header: 'Payback Period', key: 'payback', width: 14 },
      { header: 'Status', key: 'status', width: 18 },
      { header: 'Credits Generable/yr', key: 'credits', width: 20 },
      { header: 'Carbon Cost ($/t)', key: 'cost', width: 16 },
    ];
    ws.getRow(1).font = { bold: true, color: { argb: 'FFFFFFFF' } };
    ws.getRow(1).fill = { type: 'pattern', pattern: 'solid', fgColor: { argb: 'FF00B894' } };
    const companies = [
      ['Tata Steel','Steel','₹2,43,920 Cr','₹1,840 Cr','18.2%','4.2 yrs','Feasible',45000,85],
      ['Reliance Industries','Energy','₹9,74,864 Cr','₹4,210 Cr','22.5%','3.8 yrs','Highly Feasible',120000,90],
      ['ONGC','Oil & Gas','₹6,83,000 Cr','₹2,960 Cr','19.7%','4.0 yrs','Feasible',88000,78],
      ['Adani Enterprises','Conglomerate','₹2,12,432 Cr','₹1,520 Cr','16.8%','5.1 yrs','Moderate',35000,72],
      ['ITC Limited','FMCG','₹75,006 Cr','₹980 Cr','20.1%','3.5 yrs','Highly Feasible',28000,95],
      ['Mahindra & Mahindra','Auto','₹1,60,000 Cr','₹1,120 Cr','17.4%','4.7 yrs','Feasible',32000,80],
      ['NTPC','Power','₹1,62,544 Cr','₹2,400 Cr','21.0%','3.9 yrs','Highly Feasible',95000,88],
      ['Vedanta','Mining','₹1,49,944 Cr','₹1,680 Cr','17.9%','4.5 yrs','Feasible',52000,76],
      ['JSW Steel','Steel','₹1,75,000 Cr','₹1,380 Cr','16.2%','5.3 yrs','Moderate',41000,82],
      ['Coal India','Mining','₹1,41,136 Cr','₹890 Cr','14.8%','6.0 yrs','Marginal',25000,68],
      ['Indian Oil Corp','Energy','₹8,55,000 Cr','₹3,890 Cr','21.8%','3.6 yrs','Highly Feasible',110000,92],
      ['BPCL','Energy','₹5,32,000 Cr','₹2,680 Cr','20.4%','3.7 yrs','Highly Feasible',82000,86],
      ['HPCL','Energy','₹4,44,000 Cr','₹2,120 Cr','19.8%','4.1 yrs','Highly Feasible',75000,84],
      ['GAIL India','Oil & Gas','₹1,38,000 Cr','₹1,950 Cr','19.2%','4.3 yrs','Feasible',62000,74],
      ['SAIL','Steel','₹1,02,000 Cr','₹1,220 Cr','17.1%','4.8 yrs','Feasible',38000,79],
    ];
    companies.forEach(c => ws.addRow({ name:c[0], sector:c[1], revenue:c[2], npv:c[3], irr:c[4], payback:c[5], status:c[6], credits:c[7], cost:c[8] }));
    await wb.xlsx.writeFile(path.join(dir, 'blue_carbon_analysis.xlsx'));
    console.log('  ✓ Excel generated');
  } catch (e) { console.error('  ✗ Excel generation failed:', e.message); }

  // 2. PDF
  try {
    const PDFDocument = require('pdfkit');
    const doc = new PDFDocument({ margin: 50 });
    const pdfPath = path.join(dir, 'blue_carbon_proposal.pdf');
    const stream = fs.createWriteStream(pdfPath);
    doc.pipe(stream);
    doc.fontSize(28).fillColor('#00b894').text('Blue Carbon Credit', { align: 'center' });
    doc.moveDown(0.5);
    doc.fontSize(16).fillColor('#333').text('Corporate Adoption of Blue Carbon Credit Mechanism', { align: 'center' });
    doc.fontSize(12).fillColor('#666').text('Economic Feasibility & Strategic Impact Analysis', { align: 'center' });
    doc.moveDown(2);
    doc.fontSize(11).fillColor('#333');
    const sections = [
      ['Research Objectives', 'Assess economic feasibility of blue carbon credit adoption across 60 Indian companies spanning 10 sectors using NPV, IRR, and Payback Period analysis.'],
      ['Methodology', 'Quantitative financial modelling using discounted cash flow analysis, sensitivity testing, and comparative sector benchmarking across annual reports 2021-2023.'],
      ['Scope', 'Covers 10 industry categories: Energy, Steel, Oil & Gas, Power, FMCG, Auto, Mining, Conglomerate, Pharma, and Cement sectors.'],
      ['Key Hypothesis', 'High-carbon-footprint Indian corporates can achieve 15-22% IRR by investing in blue carbon credits, creating dual financial and ESG value.'],
      ['Key Findings', '18 of 60 companies show high feasibility. Average IRR: 19.2%. Average NPV: Rs.1,790 Cr. Average Payback: 4.3 years.'],
      ['Conclusion', 'Blue carbon credits represent a viable strategic ESG asset class for Indian corporates with strong financial returns and environmental impact.'],
    ];
    sections.forEach(([title, body]) => {
      doc.fontSize(14).fillColor('#00b894').text(title);
      doc.moveDown(0.3);
      doc.fontSize(10).fillColor('#444').text(body);
      doc.moveDown(1);
    });
    doc.moveDown(2);
    doc.fontSize(9).fillColor('#999').text('Developer: A. Arunachala Pradeepan | bluecarboncredit@gmail.com', { align: 'center' });
    doc.end();
    await new Promise(resolve => stream.on('finish', resolve));
    console.log('  ✓ PDF generated');
  } catch (e) { console.error('  ✗ PDF generation failed:', e.message); }

  // 3. PPTX
  try {
    const pptxgen = require('pptxgenjs');
    const pres = new pptxgen();
    pres.author = 'A. Arunachala Pradeepan';
    pres.title = 'Blue Carbon Credit - Research Presentation';

    const slides = [
      { title: 'Blue Carbon Credits', sub: 'Corporate Adoption & Economic Feasibility Analysis' },
      { title: 'What is Blue Carbon?', sub: 'Carbon sequestered in coastal & marine ecosystems — mangroves, seagrasses, tidal marshes' },
      { title: 'Research Objectives', sub: 'Economic feasibility analysis for 60 Indian corporates across 10 sectors' },
      { title: 'Methodology', sub: 'NPV, IRR, Payback Period Analysis using DCF modelling' },
      { title: 'Key Findings', sub: '18 of 60 companies show high feasibility | Avg IRR: 19.2%' },
      { title: 'Financial Analysis', sub: 'Average IRR: 19.2% | Average NPV: ₹1,790 Cr | Avg Payback: 4.3 yrs' },
      { title: 'Strategic Recommendations', sub: 'Policy, investment, and ESG framework for corporate adoption' },
      { title: 'Conclusion', sub: 'Blue Carbon as a strategic ESG asset class for Indian corporates' },
    ];
    slides.forEach((s, i) => {
      const slide = pres.addSlide();
      slide.background = { fill: '020d1f' };
      slide.addText(s.title, { x: 0.5, y: 1.5, w: 9, h: 1.5, fontSize: 32, bold: true, color: '00b894', fontFace: 'Arial' });
      slide.addText(s.sub, { x: 0.5, y: 3.2, w: 9, h: 1, fontSize: 16, color: 'e8f4f8', fontFace: 'Arial' });
      slide.addText(`Slide ${i + 1} / ${slides.length}`, { x: 0.5, y: 5, w: 3, h: 0.4, fontSize: 10, color: '7da9be' });
    });
    const buf = await pres.write({ outputType: 'nodebuffer' });
    fs.writeFileSync(path.join(dir, 'blue_carbon_presentation.pptx'), buf);
    console.log('  ✓ PPTX generated');
  } catch (e) { console.error('  ✗ PPTX generation failed:', e.message); }
}

// ─── START ───
(async () => {
  console.log('🌊 Blue Carbon Credit Server');
  console.log('───────────────────────────');
  console.log('Generating sample download files...');
  await generateSampleFiles();
  app.listen(PORT, () => {
    console.log('───────────────────────────');
    console.log(`✓ Server running: http://localhost:${PORT}`);
    console.log(`✓ SMTP: ${SMTP_USER}`);
    console.log(`✓ Developer notifications: ${DEVELOPER_EMAIL}`);
  });
})();
