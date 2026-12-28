import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { webcrypto } from 'node:crypto';

function loadCoreFromIndexHtml() {
  const html = fs.readFileSync(path.resolve(process.cwd(), 'index.html'), 'utf8');
  const start = html.indexOf('/* @core-start */');
  const end = html.indexOf('/* @core-end */');
  assert.ok(start !== -1 && end !== -1 && end > start, 'Core markers must exist in index.html');
  const code = html.slice(start, end);
  const sandbox: Record<string, unknown> = {
    globalThis: {},
    crypto: webcrypto,
    TextEncoder,
    TextDecoder,
    Buffer,
    btoa,
    atob,
    Intl,
    Date,
    Math,
    JSON,
    Array,
    Object,
    String,
    Number,
    RegExp,
    Set,
    isFinite,
    isNaN,
    parseFloat,
    parseInt,
    encodeURIComponent,
    decodeURIComponent,
    unescape,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox, { filename: 'index.html#FinTrackCore' });
  return sandbox.FinTrackCore as Record<string, (...args: unknown[]) => any>;
}

const C = loadCoreFromIndexHtml();

test('escapeHtml neutralizes XSS characters', () => {
  assert.equal(C.escapeHtml('<script>alert("x&\'")</script>'), '&lt;script&gt;alert(&quot;x&amp;&#39;&quot;)&lt;/script&gt;');
});

test('safeUrl blocks javascript and data:text/html schemes', () => {
  assert.equal(C.safeUrl('javascript:alert(1)'), '');
  assert.equal(C.safeUrl('data:text/html;base64,PHNjcmlwdD4='), '');
  assert.equal(C.safeUrl('https://maps.google.com/?q=1,2'), 'https://maps.google.com/?q=1,2');
  assert.equal(C.safeUrl('data:image/png;base64,AAAA'), 'data:image/png;base64,AAAA');
});

test('sanitizeForAudit redacts secrets, passwords, salts, and API keys', () => {
  const dirty = {
    username: 'admin',
    password: 'secretPassword',
    passwordHash: 'pbkdf2:1234',
    salt: 'abcdef',
    geminiApiKey: 'AIzaSyFakeKeyValue123456789012345',
    nested: { apiKey: 'my-key', token: 'tok', safe: 'ok' },
  };
  const clean = C.sanitizeForAudit(dirty);
  assert.equal(clean.username, 'admin');
  assert.equal(clean.password, '[REDACTED]');
  assert.equal(clean.passwordHash, '[REDACTED]');
  assert.equal(clean.salt, '[REDACTED]');
  assert.equal(clean.geminiApiKey, '[REDACTED]');
  assert.equal(clean.nested.apiKey, '[REDACTED]');
  assert.equal(clean.nested.token, '[REDACTED]');
  assert.equal(clean.nested.safe, 'ok');
});

test('hashPassword and verifyPassword work with PBKDF2-SHA256', async () => {
  const hashed = await C.hashPassword('admin123');
  assert.ok(hashed.hash.startsWith('pbkdf2:'));
  assert.equal(await C.verifyPassword('admin123', { salt: hashed.salt, passwordHash: hashed.hash }), true);
  assert.equal(await C.verifyPassword('wrongpass', { salt: hashed.salt, passwordHash: hashed.hash }), false);
});

test('Web Crypto encryptBackup / decryptBackup roundtrip with AES-256-GCM', async () => {
  const payload = { version: 1, transactions: [{ id: 'tx-1', amount: 250 }], users: [] };
  const manifest = [{ drivePath: '/FinTrack_Drive/Attachments/2026-12/a.png', size: 123 }];
  const env = await C.encryptBackup(payload, 'SuperSecretPass!2026', manifest);
  assert.equal(env.format, 'fintrack-encrypted-v1');
  assert.equal(env.kdf, 'PBKDF2-SHA256');
  assert.equal(env.cipher, 'AES-256-GCM');
  assert.deepEqual(env.driveManifest, manifest);

  const dec = await C.decryptBackup(env, 'SuperSecretPass!2026');
  assert.deepEqual(dec, payload);

  await assert.rejects(() => C.decryptBackup(env, 'wrong-passphrase'));
});

test('parseGoogleMapsUrl extracts place and coordinates across formats', () => {
  const p1 = C.parseGoogleMapsUrl('https://www.google.com/maps/place/Siam+Paragon/@13.7462,100.5347,17z');
  assert.equal(p1.place, 'Siam Paragon');
  assert.equal(p1.lat, 13.7462);
  assert.equal(p1.lng, 100.5347);

  const p2 = C.parseGoogleMapsUrl('https://www.google.com/maps?q=13.7279,100.5340');
  assert.equal(p2.lat, 13.7279);
  assert.equal(p2.lng, 100.534);
});

test('findTypoSuggestion suggests close Thai/English spelling corrections', () => {
  assert.equal(C.findTypoSuggestion('Coffe Latte', ['Coffee Latte', 'Green Tea']), 'Coffee Latte');
  assert.equal(C.findTypoSuggestion('Coffee Latte', ['Coffee Latte']), null);
  assert.equal(C.findTypoSuggestion('กาแฟเยน', ['กาแฟเย็น', 'น้ำดื่ม']), 'กาแฟเย็น');
});

test('composeItemNameFromUnits composes multiple qty/unit pairs', () => {
  assert.equal(
    C.composeItemNameFromUnits([
      { label: 'กาแฟเย็น', qty: 2, unit: 'แก้ว' },
      { label: 'ขนมปัง', qty: 1, unit: 'ชิ้น' },
    ]),
    'กาแฟเย็น 2 แก้ว, ขนมปัง 1 ชิ้น'
  );
});

test('formatDateOnly shows Buddhist Era (พ.ศ.) in Thai and Gregorian in English', () => {
  const th = C.formatDateOnly('2026-12-20', 'th');
  const en = C.formatDateOnly('2026-12-20', 'en');
  assert.ok(th.includes('2569'), `Expected Buddhist year 2569 in "${th}"`);
  assert.ok(en.includes('2026'), `Expected Gregorian year 2026 in "${en}"`);
});

test('filterTransactions handles presets, multiRanges, overnight timeWindow, itemQuery, and soft-delete', () => {
  const txs = [
    { id: '1', date: '2026-12-20', time: '09:00', type: 'expense', title: 'กาแฟเย็น', amount: 100, deleted: false },
    { id: '2', date: '2026-12-20', time: '23:30', type: 'expense', title: 'ดึก', amount: 50, deleted: false },
    { id: '3', date: '2026-11-01', time: '10:00', type: 'income', title: 'เงินเดือน', amount: 5000, deleted: false },
    { id: '4', date: '2026-12-20', time: '10:00', type: 'expense', title: 'ลบแล้ว', amount: 99, deleted: true },
  ];
  const dayRes = C.filterTransactions(txs, { preset: 'day' }, '2026-12-20T12:00:00');
  assert.equal(dayRes.length, 2);

  const winRes = C.filterTransactions(txs, { preset: 'all', timeStart: '08:00', timeEnd: '12:00' });
  assert.deepEqual(winRes.map((x: any) => x.id), ['1', '3']);

  const overnight = C.filterTransactions(txs, { preset: 'all', timeStart: '22:00', timeEnd: '06:00' });
  assert.deepEqual(overnight.map((x: any) => x.id), ['2']);

  const multi = C.filterTransactions(txs, {
    preset: 'all',
    multiRanges: [
      { start: '2026-11-01T00:00', end: '2026-11-01T23:59' },
      { start: '2026-12-20T22:00', end: '2026-12-20T23:59' },
    ],
  });
  assert.deepEqual(multi.map((x: any) => x.id), ['2', '3']);
});

test('computeAnalytics calculates breakdowns and daily totals accurately', () => {
  const txs = [
    { date: '2026-12-20', type: 'income', category: 'Salary', title: 'Salary', amount: 1000 },
    { date: '2026-12-20', type: 'expense', category: 'Food', title: 'Lunch', amount: 250 },
    { date: '2026-12-19', type: 'expense', category: 'Food', title: 'Coffee', amount: 150 },
  ];
  const a = C.computeAnalytics(txs, 'category');
  assert.equal(a.incomeTotal, 1000);
  assert.equal(a.expenseTotal, 400);
  assert.equal(a.grandTotal, 1400);
  assert.equal(a.expenseBreakdown[0].pct, 100);
  assert.equal(a.daily.length, 2);
});

test('paginate and getAntPages support Ant Design jump-5 windows', () => {
  const items = Array.from({ length: 120 }, (_, i) => i + 1);
  const p = C.paginate(items, 2, 10);
  assert.equal(p.totalPages, 12);
  assert.equal(p.slice[0], 11);
  assert.equal(p.slice.length, 10);
  assert.deepEqual(Array.from(C.getAntPages(6, 12)), [1, 'prev5', 4, 5, 6, 7, 8, 'next5', 12]);
});

test('generateCsv includes UTF-8 BOM and generateSpreadsheetML outputs valid XML', () => {
  const sample = [{ id: 't1', date: '2026-12-20', time: '09:00', type: 'expense', category: 'Food', title: 'ข้าว "ผัด"', amount: 65, location: { place: 'BKK', lat: 13.7, lng: 100.5 }, attachments: [] }];
  const csv = C.generateCsv(sample);
  assert.ok(csv.startsWith('\uFEFF'));
  assert.ok(csv.includes('"ข้าว ""ผัด"""'));
  const xml = C.generateSpreadsheetML(sample, 'FinTrack Cloud');
  assert.ok(xml.includes('<?mso-application progid="Excel.Sheet"?>'));
  assert.ok(xml.includes('<Data ss:Type="Number">65.00</Data>'));
});

test('diagnoseLogin distinguishes empty, corrupt, missing user, bad hash, wrong password, and success', async () => {
  const hashed = await C.hashPassword('admin123');
  const users = [{ id: 'u1', username: 'admin', role: 'admin', salt: hashed.salt, passwordHash: hashed.hash }];

  assert.equal((await C.diagnoseLogin(users, '', 'abc')).reason, 'empty_fields');
  assert.equal((await C.diagnoseLogin([], 'admin', 'admin123')).reason, 'corrupt_users');
  assert.equal((await C.diagnoseLogin(users, 'ghost', 'admin123')).reason, 'user_not_found');
  assert.equal((await C.diagnoseLogin([{ username: 'admin', salt: 'aa', passwordHash: 'plaintext' }], 'admin', '1234')).reason, 'invalid_hash');
  assert.equal((await C.diagnoseLogin(users, 'admin', 'wrong')).reason, 'wrong_password');

  const ok = await C.diagnoseLogin(users, '  ADMIN ', 'admin123');
  assert.equal(ok.ok, true);
  assert.equal(ok.reason, 'ok');
  assert.equal(ok.user.username, 'admin');
});

test('validatePasswordReset enforces username confirmation and password rules', () => {
  assert.equal(C.validatePasswordReset({ targetUsername: '', confirmUsername: '', newPassword: 'abcd', confirmPassword: 'abcd' }).reason, 'missing_username');
  assert.equal(C.validatePasswordReset({ targetUsername: 'admin', confirmUsername: 'viewer', newPassword: 'abcd', confirmPassword: 'abcd' }).reason, 'confirm_mismatch');
  assert.equal(C.validatePasswordReset({ targetUsername: 'admin', confirmUsername: 'admin', newPassword: '123', confirmPassword: '123' }).reason, 'too_short');
  assert.equal(C.validatePasswordReset({ targetUsername: 'admin', confirmUsername: 'admin', newPassword: 'abcd', confirmPassword: 'abce' }).reason, 'password_mismatch');
  assert.equal(C.validatePasswordReset({ targetUsername: 'admin', confirmUsername: 'ADMIN', newPassword: 'newpass', confirmPassword: 'newpass' }).ok, true);
});

test('applyPasswordResetPreserveData updates only password hash/salt and preserves all transactions and settings', async () => {
  const oldHash = await C.hashPassword('oldpass');
  const newHash = await C.hashPassword('newpass99');
  const appState = {
    settings: { appName: 'My Ledger', palette: 'indigo' },
    transactions: [
      { id: 't1', amount: 500, deleted: false },
      { id: 't2', amount: 200, deleted: true },
    ],
    auditLogs: [{ id: 'l1', action: 'SYSTEM_INIT' }],
    users: [
      { id: 'u-admin', username: 'admin', role: 'admin', canViewAttachments: true, salt: oldHash.salt, passwordHash: oldHash.hash },
    ],
  };

  const res = C.applyPasswordResetPreserveData(appState, 'admin', newHash);
  assert.equal(res.ok, true);
  assert.equal(res.createdAdmin, false);
  assert.equal(res.keptTransactions, 1);
  assert.equal(appState.settings.appName, 'My Ledger');
  assert.equal(appState.transactions.length, 2);
  assert.equal(appState.auditLogs.length, 1);
  assert.equal((await C.diagnoseLogin(appState.users, 'admin', 'newpass99')).ok, true);
  assert.equal((await C.diagnoseLogin(appState.users, 'admin', 'oldpass')).ok, false);

  // Also repairs missing/corrupted users list without touching transactions
  const brokenState = { transactions: [{ id: 't9', amount: 999, deleted: false }], users: [] };
  const repair = C.applyPasswordResetPreserveData(brokenState, 'admin', newHash);
  assert.equal(repair.ok, true);
  assert.equal(repair.createdAdmin, true);
  assert.equal(repair.keptTransactions, 1);
  assert.equal(brokenState.users.length, 1);
  assert.equal(brokenState.transactions.length, 1);
});

test('validateGoogleClientId checks format strictly', () => {
  assert.equal(C.validateGoogleClientId('').ok, false);
  assert.equal(C.validateGoogleClientId('').reason, 'empty');
  assert.equal(C.validateGoogleClientId('not-a-valid-id').ok, false);
  assert.equal(C.validateGoogleClientId('not-a-valid-id').reason, 'invalid_format');
  assert.equal(C.validateGoogleClientId('123456-abc_def.apps.googleusercontent.com').ok, true);
  assert.equal(C.validateGoogleClientId('  123456-abc.apps.googleusercontent.com  ').value, '123456-abc.apps.googleusercontent.com');
});

test('getAttachmentMonthFolder extracts YYYY-MM from ISO date', () => {
  assert.equal(C.getAttachmentMonthFolder('2026-12-20'), '2026-12');
  assert.equal(C.getAttachmentMonthFolder('2025-03-01T10:00:00Z'), '2025-03');
  assert.match(C.getAttachmentMonthFolder('invalid'), /^\d{4}-\d{2}$/);
});

test('buildDriveDbPayload strips geminiApiKey, sanitizes audit logs, and omits base64 only when uploaded to Drive', () => {
  const input = {
    updatedAt: '2026-12-21T03:00:00.000Z',
    settings: { appName: 'FinTrack Cloud', geminiApiKey: 'AIzaSecretShouldNotSync', googleMapsApiKey: 'AIzaMapsKeyShouldNotSync', googleClientId: '123-abc.apps.googleusercontent.com', shortcuts: { undo: 'Ctrl+Z' } },
    users: [{ id: 'u1', username: 'admin', passwordHash: 'pbkdf2:abc', salt: 's1' }],
    transactions: [
      {
        id: 'tx1',
        date: '2026-12-20',
        attachments: [
          { id: 'a1', name: 'up.png', mime: 'image/png', dataUrl: 'data:image/png;base64,AAAA', driveFileId: 'drive-1', driveWebViewLink: 'https://drive.google.com/file/d/drive-1/view' },
          { id: 'a2', name: 'local.png', mime: 'image/png', dataUrl: 'data:image/png;base64,BBBB', driveFileId: null },
        ],
      },
    ],
    auditLogs: [
      { id: 'l1', timestamp: '2026-12-21T03:00:00.000Z', actor: 'admin', action: 'SETTINGS_UPDATE', before: { apiKey: 'raw' }, after: { ok: true } },
    ],
  };

  const payload = C.buildDriveDbPayload(input);
  assert.equal(payload.format, 'fintrack-drive-db-v1');
  assert.equal(payload.schemaVersion, 1);
  assert.equal(payload.updatedAt, '2026-12-21T03:00:00.000Z');
  assert.equal(payload.settings.geminiApiKey, '');
  assert.equal(payload.settings.googleMapsApiKey, '');
  assert.equal(payload.settings.googleClientId, '123-abc.apps.googleusercontent.com');
  assert.equal(payload.transactions[0].attachments[0].dataUrl, undefined);
  assert.equal(payload.transactions[0].attachments[0].driveFileId, 'drive-1');
  assert.equal(payload.transactions[0].attachments[1].dataUrl, 'data:image/png;base64,BBBB');
  assert.equal(payload.auditLogs[0].before.apiKey, '[REDACTED]');
  // Ensure original state was not mutated
  assert.equal(input.settings.geminiApiKey, 'AIzaSecretShouldNotSync');
  assert.equal(input.settings.googleMapsApiKey, 'AIzaMapsKeyShouldNotSync');
});

test('resolveDriveConflict compares timestamps and active transaction counts', () => {
  const localBase = { updatedAt: '2026-12-21T03:00:00.000Z', transactions: [{ id: '1', deleted: false }] };
  assert.equal(C.resolveDriveConflict(localBase, null).status, 'no_remote');
  assert.equal(C.resolveDriveConflict(localBase, { updatedAt: '2026-12-21T03:00:00.500Z', transactions: [{ id: '1', deleted: false }] }).status, 'same');
  assert.equal(C.resolveDriveConflict(localBase, { updatedAt: '2026-12-21T04:00:00.000Z', transactions: [{ id: '1', deleted: false }] }).status, 'remote_newer');
  assert.equal(C.resolveDriveConflict(localBase, { updatedAt: '2026-12-21T02:00:00.000Z', transactions: [{ id: '1', deleted: false }] }).status, 'local_newer');
  assert.equal(C.resolveDriveConflict(localBase, { updatedAt: '2026-12-21T03:00:00.000Z', transactions: [{ id: '1', deleted: false }, { id: '2', deleted: false }] }).status, 'conflict');
});

test('mergeAttachmentCache preserves local base64 preview when remote DB omits it', () => {
  const localTxs = [{ id: 'tx1', attachments: [{ id: 'a1', dataUrl: 'data:image/png;base64,LOCAL' }] }];
  const remoteTxs = [{ id: 'tx1', attachments: [{ id: 'a1', driveFileId: 'drive-1' }] }];
  const merged = C.mergeAttachmentCache(localTxs, remoteTxs);
  assert.equal(merged[0].attachments[0].dataUrl, 'data:image/png;base64,LOCAL');
  assert.equal(merged[0].attachments[0].driveFileId, 'drive-1');
});

test('dataUrlToUploadParts decodes base64 image dataURL and rejects invalid inputs', () => {
  const res = C.dataUrlToUploadParts('data:image/png;base64,aGVsbG8=', 'image/png');
  assert.ok(res);
  assert.equal(res.mime, 'image/png');
  assert.equal(Buffer.from(res.bytes).toString('utf8'), 'hello');
  assert.equal(C.dataUrlToUploadParts('javascript:alert(1)', 'image/png'), null);
});

test('composeTitleWithBase preserves typed item title when appending qty/unit rows', () => {
  assert.equal(
    C.composeTitleWithBase('น้ำแข็งหลอดใหญ่', [{ label: '', qty: '', unit: '' }]),
    'น้ำแข็งหลอดใหญ่'
  );
  assert.equal(
    C.composeTitleWithBase('น้ำแข็งหลอดใหญ่', [{ label: '', qty: '1', unit: 'ถุง' }]),
    'น้ำแข็งหลอดใหญ่ 1 ถุง'
  );
  assert.equal(
    C.composeTitleWithBase('น้ำแข็งหลอดใหญ่', [
      { label: '', qty: '1', unit: 'ถุง' },
      { label: '', qty: '2', unit: 'ขวด' },
    ]),
    'น้ำแข็งหลอดใหญ่ 1 ถุง, 2 ขวด'
  );
  assert.equal(
    C.composeTitleWithBase('อาหารเย็น', [{ label: 'ข้าวผัด', qty: 2, unit: 'กล่อง' }]),
    'อาหารเย็น · ข้าวผัด 2 กล่อง'
  );
});

test('resolveMapsApiKey prefers user settings key and ignores unreplaced Vite placeholder', () => {
  assert.equal(C.resolveMapsApiKey('user-key-123', 'vite-key-456'), 'user-key-123');
  assert.equal(C.resolveMapsApiKey('', '%VITE_GOOGLE_MAPS_API_KEY%'), '');
  assert.equal(C.resolveMapsApiKey('%VITE_GOOGLE_MAPS_API_KEY%', 'vite-key-456'), 'vite-key-456');
  assert.equal(C.resolveMapsApiKey('   ', '  vite-key-789  '), 'vite-key-789');
  assert.equal(C.resolveMapsApiKey('', ''), '');
});

test('isSessionExpired respects per-user timeoutMinutes and manual-only mode (0)', () => {
  const now = 1_700_000_000_000;
  const session5m = { userId: 'u1', startedAt: now - 5 * 60_000, lastActiveAt: now - 5 * 60_000 };
  const session16m = { userId: 'u1', startedAt: now - 16 * 60_000, lastActiveAt: now - 16 * 60_000 };

  assert.equal(C.isSessionExpired(session16m, { sessionTimeoutMinutes: 0 }, now), false);
  assert.equal(C.isSessionExpired(session5m, { sessionTimeoutMinutes: 15 }, now), false);
  assert.equal(C.isSessionExpired(session16m, { sessionTimeoutMinutes: 15 }, now), true);
  assert.equal(C.isSessionExpired(null, { sessionTimeoutMinutes: 0 }, now), true);
  assert.equal(C.isSessionExpired(session5m, null, now), true);
});

test('normalizeUserIds deduplicates colliding ids and defaults sessionTimeoutMinutes to 0', () => {
  const normalized = C.normalizeUserIds([
    { id: 'u-dup', username: 'admin' },
    { id: 'u-dup', username: 'topp.pyy', sessionTimeoutMinutes: 30 },
    { username: 'viewer' },
  ]);
  assert.equal(normalized.length, 3);
  const ids = new Set(normalized.map((u: any) => u.id));
  assert.equal(ids.size, 3);
  assert.equal(normalized[0].sessionTimeoutMinutes, 0);
  assert.equal(normalized[1].sessionTimeoutMinutes, 30);
  assert.equal(normalized[2].sessionTimeoutMinutes, 0);
});

test('isDriveTokenReusable enforces memory_only, expiry buffer, and 24h mode', () => {
  const now = 1_700_000_000_000;
  const valid = { token: 'tok-abc', expiresAt: now + 30 * 60_000, connectedAt: now - 10 * 60_000 };
  const nearExpiry = { token: 'tok-abc', expiresAt: now + 10_000, connectedAt: now - 59 * 60_000 };
  const oldConn = { token: 'tok-abc', expiresAt: now + 30 * 60_000, connectedAt: now - 25 * 60 * 60_000 };

  assert.equal(C.isDriveTokenReusable(valid, now, 'disconnect_manual'), true);
  assert.equal(C.isDriveTokenReusable(valid, now, '24h'), true);
  assert.equal(C.isDriveTokenReusable(valid, now, 'memory_only'), false);
  assert.equal(C.isDriveTokenReusable(nearExpiry, now, 'disconnect_manual'), false);
  assert.equal(C.isDriveTokenReusable(oldConn, now, '24h'), false);
  assert.equal(C.isDriveTokenReusable(oldConn, now, 'disconnect_manual'), true);
  assert.equal(C.isDriveTokenReusable(null, now, 'disconnect_manual'), false);
});
