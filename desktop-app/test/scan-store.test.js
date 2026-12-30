const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { beforeEach, afterEach, test } = require('node:test');
const { createScanStore } = require('../scan-store');

let root, store;
beforeEach(() => { root = fs.mkdtempSync(path.join(os.tmpdir(), 'xdscan-')); store = createScanStore(root); });
afterEach(() => fs.rmSync(root, { recursive: true, force: true }));

const results = (domain = 'shop.vn') => ({ domain, target: `https://${domain}`, findings: [{ title: 'Lỗi' }] });

test('a saved scan can be listed and reopened unchanged', () => {
    assert.deepEqual(store.list(), []);
    const meta = store.save(results(), { operator: 'Nguyễn Văn A', authorization: 'HD-01', grade: 'B', findings: 1 });
    assert.deepEqual(store.list(), [meta]);
    assert.deepEqual(store.load(meta.id), { meta, results: results() });
    assert.equal(meta.operator, 'Nguyễn Văn A');
});

test('newest scans come first', () => {
    store.save(results('a.vn'), {}, new Date('2026-01-01T00:00:00Z'));
    store.save(results('b.vn'), {}, new Date('2026-03-01T00:00:00Z'));
    store.save(results('c.vn'), {}, new Date('2026-02-01T00:00:00Z'));
    assert.deepEqual(store.list().map((m) => m.domain), ['b.vn', 'c.vn', 'a.vn']);
});

test('client data is private to the computer account', { skip: process.platform === 'win32' }, () => {
    store.save(results());
    const dir = path.join(root, 'scans');
    assert.equal(fs.statSync(dir).mode & 0o777, 0o700);
    for (const n of fs.readdirSync(dir)) assert.equal(fs.statSync(path.join(dir, n)).mode & 0o777, 0o600);
});

test('ids cannot reach outside the store', () => {
    fs.writeFileSync(path.join(root, 'settings.json'), '{}');
    for (const id of ['../settings', '', null, '20260101T000000-abcdefgh', '20260101T000000-abcdef01/../../settings']) {
        assert.throws(() => store.load(id), /Invalid scan id/);
        assert.throws(() => store.remove(id), /Invalid scan id/);
    }
    assert.ok(fs.existsSync(path.join(root, 'settings.json')));
});

test('removing deletes the results and the summary', () => {
    const meta = store.save(results());
    store.remove(meta.id);
    assert.deepEqual(fs.readdirSync(path.join(root, 'scans')), []);
    assert.throws(() => store.load(meta.id), /not found/);
});

test('a damaged summary does not hide the other scans', () => {
    const good = store.save(results());
    fs.writeFileSync(path.join(root, 'scans', '20260101T000000-abcdef01.meta.json'), '{broken');
    assert.deepEqual(store.list(), [good]);
});

const report = (scanId, scannedAt, extra = {}) => ({ kind: 'security', scanId, scannedAt, savedAt: '2026-12-31T00:00:00Z', ...extra });

test('a report is compared with the previous scan, never with itself or a later one', () => {
    store.saveReport('shop.vn', report('s1', '2026-01-01', { grade: 'F' }));
    store.saveReport('shop.vn', report('s2', '2026-02-01', { grade: 'C' }));
    assert.equal(store.previousReport('shop.vn', 'security', { scanId: 's2', scannedAt: '2026-02-01' }).scanId, 's1');
    assert.equal(store.previousReport('shop.vn', 'security', { scanId: 's1', scannedAt: '2026-01-01' }), null);
    assert.equal(store.previousReport('shop.vn', 'security', { scanId: 's3', scannedAt: '2026-03-01' }).scanId, 's2');
    assert.equal(store.previousReport('shop.vn', 'seo', { scanId: 's3', scannedAt: '2026-03-01' }), null);
});

test('exporting again replaces the entry; exporting an old scan keeps the order', () => {
    store.saveReport('shop.vn', report('s2', '2026-02-01'));
    store.saveReport('shop.vn', report('s1', '2026-01-01'));
    store.saveReport('shop.vn', report('s1', '2026-01-01', { client: 'ABC' }));
    const saved = JSON.parse(fs.readFileSync(path.join(root, 'scan-history', 'shop.vn.json'), 'utf8'));
    assert.deepEqual(saved.map((e) => e.scanId), ['s1', 's2']);
    assert.equal(saved[0].client, 'ABC');
});

test('history written by earlier versions still works', () => {
    fs.mkdirSync(path.join(root, 'scan-history'));
    fs.writeFileSync(path.join(root, 'scan-history', 'shop.vn.json'), JSON.stringify([{ savedAt: '2026-09-15T00:00:00Z', grade: 'F' }]));
    assert.equal(store.previousReport('shop.vn', 'security', { scanId: 's1', scannedAt: '2026-10-01T00:00:00Z' }).grade, 'F');
});
