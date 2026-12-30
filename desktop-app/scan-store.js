// Local storage for completed scans and delivered reports. No Electron imports, so it can be
// tested with plain Node. Files hold client findings: they are readable by the owner only.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const ID = /^\d{8}T\d{6}-[0-9a-f]{8}$/;
const MAX_SCAN_BYTES = 50 * 1024 * 1024;
const MAX_REPORTS_PER_SITE = 20;

const readJson = (file) => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; } };

// Written to a temporary name first: a crash can never leave a half-written scan behind
function writeJson(file, text) {
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const tmp = `${file}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, text, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, file);
}

function createScanStore(root) {
    // --- Completed scans: <id>.json holds the results, <id>.meta.json the summary for the list ---
    const scans = path.join(root, 'scans');
    const file = (id, suffix) => {
        if (typeof id !== 'string' || !ID.test(id)) throw new Error('Invalid scan id');
        return path.join(scans, id + suffix);
    };
    const text = (v, max) => String(v ?? '').slice(0, max);

    function save(results, info = {}, now = new Date()) {
        if (!results || typeof results !== 'object' || !results.domain) throw new Error('Invalid scan');
        const body = JSON.stringify(results);
        if (Buffer.byteLength(body) > MAX_SCAN_BYTES) throw new Error('Scan too large to store');
        const stamp = now.toISOString().replace(/[-:]/g, '').slice(0, 15);
        const meta = {
            id: `${stamp}-${crypto.randomBytes(4).toString('hex')}`,
            scannedAt: now.toISOString(),
            domain: text(results.domain, 253),
            target: text(results.target, 2048),
            operator: text(info.operator, 100),
            authorization: text(info.authorization, 200),
            grade: info.grade ? text(info.grade, 1) : null,
            findings: Number(info.findings) || 0,
        };
        writeJson(file(meta.id, '.json'), body);
        writeJson(file(meta.id, '.meta.json'), JSON.stringify(meta));
        return meta;
    }

    function list() {
        let names = [];
        try { names = fs.readdirSync(scans); } catch { /* nothing stored yet */ }
        return names.filter((n) => n.endsWith('.meta.json') && ID.test(n.slice(0, -10)))
            .map((n) => readJson(path.join(scans, n)))
            .filter((m) => m && m.id && m.scannedAt)
            .sort((a, b) => b.scannedAt.localeCompare(a.scannedAt));
    }

    function load(id) {
        const meta = readJson(file(id, '.meta.json'));
        const results = readJson(file(id, '.json'));
        if (!meta || !results) throw new Error('Scan not found');
        return { meta, results };
    }

    function remove(id) {
        fs.rmSync(file(id, '.json'), { force: true });
        fs.rmSync(file(id, '.meta.json'), { force: true });
        return true;
    }

    // --- Delivered reports: the baselines for the progress section of the next report ---
    const reportsFile = (domain) => path.join(root, 'scan-history',
        `${String(domain).toLowerCase().replace(/[^a-z0-9.-]/g, '_').slice(0, 200)}.json`);
    const reports = (domain) => { const r = readJson(reportsFile(domain)); return Array.isArray(r) ? r : []; };
    // Entries written before 1.3.0 have neither a scan id, a scan time nor (the oldest) a kind
    const kindOf = (e) => e.kind || 'security';
    const timeOf = (e) => e.scannedAt || e.savedAt || '';

    /** Latest report delivered for a scan older than this one, so re-exporting never compares a scan with itself. */
    function previousReport(domain, kind = 'security', { scanId = null, scannedAt = null } = {}) {
        return reports(domain)
            .filter((e) => kindOf(e) === kind && !(scanId && e.scanId === scanId) && (!scannedAt || timeOf(e) < scannedAt))
            .sort((a, b) => timeOf(a).localeCompare(timeOf(b)))
            .at(-1) || null;
    }

    /** Records a delivered report; exporting the same scan again replaces its entry. */
    function saveReport(domain, entry) {
        const kept = reports(domain).filter((e) => !(entry.scanId && e.scanId === entry.scanId && kindOf(e) === kindOf(entry)));
        const next = kept.concat([entry]).sort((a, b) => timeOf(a).localeCompare(timeOf(b))).slice(-MAX_REPORTS_PER_SITE);
        writeJson(reportsFile(domain), JSON.stringify(next));
        return true;
    }

    return { save, list, load, remove, previousReport, saveReport };
}

module.exports = { createScanStore };
