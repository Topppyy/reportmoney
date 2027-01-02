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
    Uint8Array,
    ArrayBuffer,
    DataView,
    Error,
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
  return sandbox.FinTrackCore as Record<string, any>;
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

test('filterTransactions matches itemQuery against details, category, and place', () => {
  const txs = [
    { id: '1', date: '2026-12-20', time: '09:00', type: 'expense', category: 'Food', title: 'อาหารเที่ยง', details: 'โทร 081-999-8888 โต๊ะ 4', location: { place: 'สยาม' }, deleted: false },
    { id: '2', date: '2026-12-20', time: '10:00', type: 'expense', category: 'Transport', title: 'BTS', details: 'บัตรแรบบิท', location: { place: 'อโศก' }, deleted: false },
  ];
  assert.deepEqual(C.filterTransactions(txs, { preset: 'all', itemQuery: '081-999' }).map((x: any) => x.id), ['1']);
  assert.deepEqual(C.filterTransactions(txs, { preset: 'all', itemQuery: 'อโศก' }).map((x: any) => x.id), ['2']);
  assert.deepEqual(C.filterTransactions(txs, { preset: 'all', itemQuery: 'transport' }).map((x: any) => x.id), ['2']);
});

test('generateCsv and generateSpreadsheetML include details and honor visibleCols filter', () => {
  const sample = [{ id: 't1', date: '2026-12-20', time: '09:00', type: 'expense', category: 'Food', title: 'ข้าวผัด', details: 'โทร 089-111-2222', amount: 65, location: { place: 'BKK', lat: 13.7, lng: 100.5 }, attachments: [] }];
  const fullCsv = C.generateCsv(sample);
  assert.ok(fullCsv.includes('Details'));
  assert.ok(fullCsv.includes('โทร 089-111-2222'));

  const filteredCsv = C.generateCsv(sample, ['title', 'details', 'amount']);
  assert.ok(filteredCsv.includes('Details'));
  assert.ok(filteredCsv.includes('Amount'));
  assert.ok(!filteredCsv.includes('Place'));

  const filteredXml = C.generateSpreadsheetML(sample, 'Test', ['title', 'details', 'amount']);
  assert.ok(filteredXml.includes('โทร 089-111-2222'));
  assert.ok(!filteredXml.includes('<Data ss:Type="String">Place</Data>'));
});

test('clampMapHeight, normalizeVisibleColumns, and summarizeAuditEntry handle edge cases safely', () => {
  assert.equal(C.clampMapHeight(50), 120);
  assert.equal(C.clampMapHeight(999), 999);
  assert.equal(C.clampMapHeight(3000), 2400);
  assert.equal(C.clampMapHeight(400), 400);
  assert.equal(C.clampMapHeight('bad'), 268);

  assert.deepEqual(Array.from(C.normalizeVisibleColumns([], ['a', 'b'])), ['a', 'b']);
  assert.deepEqual(Array.from(C.normalizeVisibleColumns(['x', 'y'], ['a', 'b'])), ['a', 'b']);
  assert.deepEqual(Array.from(C.normalizeVisibleColumns(['b', 'z', 'b'], ['a', 'b', 'c'])), ['b']);

  const summary = C.summarizeAuditEntry({ after: { title: 'ซื้อน้ำแข็ง', details: 'โทร 081-234', amount: 50 } });
  assert.ok(summary.includes('ซื้อน้ำแข็ง'));
  assert.ok(summary.includes('โทร 081-234'));
  assert.ok(summary.includes('50'));
  assert.equal(C.summarizeAuditEntry(null), '—');
});

test('parseColorInput, hexToRgbString, getContrastRatio, and pickReadableText handle Hex and RGB', () => {
  assert.equal(C.parseColorInput('#0008ff'), '#0008FF');
  assert.equal(C.parseColorInput('#08f'), '#0088FF');
  assert.equal(C.parseColorInput('0008ff'), '#0008FF');
  assert.equal(C.parseColorInput('0, 8, 255'), '#0008FF');
  assert.equal(C.parseColorInput('rgb(0, 8, 255)'), '#0008FF');
  assert.equal(C.parseColorInput('rgba(255, 0, 128, 0.8)'), '#FF0080');
  assert.equal(C.parseColorInput('999, 0, 0'), null);
  assert.equal(C.parseColorInput('not-a-color'), null);

  assert.equal(C.hexToRgbString('#0008FF'), '0, 8, 255');
  assert.equal(C.hexToRgbString('xyz'), '');
  assert.ok(C.getContrastRatio('#000000', '#FFFFFF') > 20);
  assert.equal(C.pickReadableText('#0008FF'), '#FFFFFF');
  assert.equal(C.pickReadableText('#FACC15'), '#0F172A');
});

test('classifyAuditAction maps actions into system, auth, data, and admin groups', () => {
  assert.equal(C.classifyAuditAction('SYSTEM_INIT'), 'system');
  assert.equal(C.classifyAuditAction('AUTH_LOGIN'), 'auth');
  assert.equal(C.classifyAuditAction('PASSWORD_RESET'), 'auth');
  assert.equal(C.classifyAuditAction('TX_CREATE'), 'data');
  assert.equal(C.classifyAuditAction('TX_BULK_UPDATE'), 'data');
  assert.equal(C.classifyAuditAction('EXPORT_CSV'), 'data');
  assert.equal(C.classifyAuditAction('USER_CREATE'), 'admin');
  assert.equal(C.classifyAuditAction('SETTINGS_UPDATE'), 'admin');
});

test('getWeekdayIndex, formatDateWithPattern, formatTimeWithMode, and formatDateTimeWithPattern format TH/US/ISO accurately', () => {
  // 2026-09-03 is Thursday (4); 2026-09-06 is Sunday (0)
  assert.equal(C.getWeekdayIndex('2026-09-03'), 4);
  assert.equal(C.getWeekdayIndex('2026-09-06'), 0);

  assert.equal(C.formatDateWithPattern('2026-09-06', 'th_full', 'th'), 'วันอาทิตย์ที่ 6 กันยายน พ.ศ. 2569');
  assert.equal(C.formatDateWithPattern('2026-09-06', 'th_short', 'th'), 'อา. 6/9/69');
  assert.equal(C.formatDateWithPattern('2026-09-06', 'us_full', 'en'), 'Sunday, September 6, 2026');
  assert.equal(C.formatDateWithPattern('2026-09-06', 'us_short', 'en'), 'Sun. 9/6/2026');
  assert.equal(C.formatDateWithPattern('2026-09-06', 'us_dmy', 'en'), 'Sun. 6/9/2026');
  assert.equal(C.formatDateWithPattern('2026-09-06', 'iso', 'th'), '2026-09-06');

  assert.equal(C.formatTimeWithMode('14:05', '24h'), '14:05');
  assert.equal(C.formatTimeWithMode('14:05', '12h'), '2:05 PM');
  assert.equal(C.formatTimeWithMode('00:30', '12h'), '12:30 AM');
  assert.equal(C.formatTimeWithMode('14:05', 'none'), '');

  const dt = C.formatDateTimeWithPattern('2026-09-06T07:05:00Z', 'th_short', '12h', 'th', 'Asia/Bangkok');
  assert.equal(dt, 'อา. 6/9/69 2:05 PM');
});

test('applyBulkEditToTransactions updates only patched fields on selected non-deleted rows', () => {
  const txs = [
    { id: '1', date: '2026-12-01', time: '09:00', type: 'expense', category: 'Food', details: 'old', location: { place: 'A', lat: 13.7, lng: 100.5 }, deleted: false },
    { id: '2', date: '2026-12-02', time: '10:00', type: 'income', category: 'Salary', details: 'keep', location: null, deleted: false },
    { id: '3', date: '2026-12-03', time: '11:00', type: 'expense', category: 'Misc', details: 'del', location: null, deleted: true },
  ];
  const res = C.applyBulkEditToTransactions(txs, ['1', '3'], { date: '2026-12-25', time: '14:30', details: 'new note', place: 'B' });
  assert.equal(res.updatedCount, 1);
  assert.equal(txs[0].date, '2026-12-25');
  assert.equal(txs[0].time, '14:30');
  assert.equal(txs[0].type, 'expense');
  assert.equal(txs[0].category, 'Food');
  assert.equal(txs[0].details, 'new note');
  assert.equal(txs[0].location!.place, 'B');
  assert.equal(txs[0].location!.lat, 13.7);
  assert.equal(txs[1].date, '2026-12-02');
  assert.equal(txs[2].date, '2026-12-03');
  assert.equal(res.beforeList[0].date, '2026-12-01');
  assert.equal(res.afterList[0].date, '2026-12-25');
});

test('generateSpreadsheetML applies styleOpts for header, income/expense colors, title, totals, and date pattern', () => {
  const sample = [
    { id: 't1', date: '2026-09-06', time: '14:30', type: 'income', category: 'Salary', title: 'เงินเดือน', amount: 1000, attachments: [] },
    { id: 't2', date: '2026-09-06', time: '15:00', type: 'expense', category: 'Food', title: 'ข้าว', amount: 65, attachments: [] },
  ];
  const xml = C.generateSpreadsheetML(sample, 'Styled Report', ['date', 'type', 'title', 'amount'], {
    headerBg: '#1E3A8A',
    headerText: '#FFFFFF',
    incomeColor: '#059669',
    expenseColor: '#DC2626',
    showTitle: true,
    showTotals: true,
    showGeneratedAt: true,
    datePattern: 'th_short',
    timeFormat: '12h',
    lang: 'th',
  });
  assert.ok(xml.includes('ss:Color="#1E3A8A"'));
  assert.ok(xml.includes('ss:Color="#059669"'));
  assert.ok(xml.includes('ss:Color="#DC2626"'));
  assert.ok(xml.includes('Styled Report'));
  assert.ok(xml.includes('Income Total'));
  assert.ok(xml.includes('Expense Total'));
  assert.ok(xml.includes('อา. 6/9/69'));
  assert.ok(xml.includes('2:30 PM'));
});

test('ensureDarkReadable keeps readable colors and lifts dark headings in dark mode', () => {
  assert.equal(C.ensureDarkReadable('#1E3A8A', false), '#1E3A8A');
  const lifted = C.ensureDarkReadable('#1E3A8A', true);
  assert.ok(lifted.startsWith('#'));
  assert.ok(C.getContrastRatio(lifted, '#0F172A') >= 4.5, `Expected >= 4.5 contrast, got ${C.getContrastRatio(lifted, '#0F172A')}`);
  assert.equal(C.ensureDarkReadable('#F8FAFC', true), '#F8FAFC');
  assert.equal(C.ensureDarkReadable('not-a-color', true), '');
});

test('sanitizeFontFamily removes unsafe CSS/HTML characters', () => {
  assert.equal(C.sanitizeFontFamily('TH Sarabun New"; background:red;<x>'), 'TH Sarabun New background:redx');
  assert.equal(C.sanitizeFontFamily('  Kanit   '), 'Kanit');
});

test('buildCalendarMatrix supports Sunday and Monday week starts', () => {
  // Dec 2026: Dec 1 is Tuesday (dow=2)
  const sunMat = C.buildCalendarMatrix(2026, 11, 'sunday');
  assert.equal(sunMat.length, 6);
  assert.equal(sunMat[0].length, 7);
  assert.equal(sunMat[0][0].dow, 0);
  assert.equal(sunMat[0][0].dateISO, '2026-11-29');
  assert.equal(sunMat[0][2].dateISO, '2026-12-01');
  assert.equal(sunMat[0][2].inMonth, true);

  const monMat = C.buildCalendarMatrix(2026, 11, 'monday');
  assert.equal(monMat.length, 6);
  assert.equal(monMat[0][0].dow, 1);
  assert.equal(monMat[0][0].dateISO, '2026-11-30');
  assert.equal(monMat[0][1].dateISO, '2026-12-01');
});

test('filterTransactions weekly preset respects weekStart sunday vs monday', () => {
  // 2026-12-20 is Sunday; 2026-12-19 is Saturday; 2026-12-14 is Monday
  const txs = [
    { id: 'mon', date: '2026-12-14', time: '09:00', type: 'expense', amount: 10, deleted: false },
    { id: 'sat', date: '2026-12-19', time: '09:00', type: 'expense', amount: 20, deleted: false },
    { id: 'sun', date: '2026-12-20', time: '09:00', type: 'expense', amount: 30, deleted: false },
  ];
  const sunWeek = C.filterTransactions(txs, { preset: 'week', weekStart: 'sunday' }, '2026-12-20T12:00:00');
  assert.deepEqual(sunWeek.map((x: any) => x.id), ['sun']);

  const monWeek = C.filterTransactions(txs, { preset: 'week', weekStart: 'monday' }, '2026-12-20T12:00:00');
  assert.deepEqual(monWeek.map((x: any) => x.id), ['mon', 'sat', 'sun']);
});

test('Base32 encode/decode roundtrip and RFC 6238 TOTP vectors', async () => {
  const sample = new Uint8Array([0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21]);
  const enc = C.base32Encode(sample);
  const dec = C.base32Decode(enc);
  assert.deepEqual(Array.from(dec), Array.from(sample));

  // RFC 6238 Appendix B test secret "12345678901234567890" -> Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
  const rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  // T=59s -> counter=1 -> 6-digit SHA1 TOTP = 287082
  assert.equal(await C.computeTotp(rfcSecret, 1), '287082');
  // T=1111111109s -> counter=37037036 -> 6-digit = 081804
  assert.equal(await C.computeTotp(rfcSecret, Math.floor(1111111109 / 30)), '081804');

  const nowMs = 1111111109 * 1000;
  assert.equal(await C.verifyTotpCode(rfcSecret, '081804', nowMs, 1), true);
  const prevCode = await C.computeTotp(rfcSecret, Math.floor(1111111109 / 30) - 1);
  assert.equal(await C.verifyTotpCode(rfcSecret, prevCode, nowMs, 1), true);
  assert.equal(await C.verifyTotpCode(rfcSecret, '999999', nowMs, 1), false);
  assert.equal(await C.verifyTotpCode(rfcSecret, '12ab56', nowMs, 1), false);

  const gen = C.generateTotpSecret(20);
  assert.equal(gen.length, 32);
  assert.match(gen, /^[A-Z2-7]+$/);

  const uri = C.buildOtpAuthUri({ issuer: 'FinTrack Cloud', account: 'admin', secret: rfcSecret });
  assert.ok(uri.startsWith('otpauth://totp/FinTrack%20Cloud:admin?secret='));
  assert.ok(uri.includes('&algorithm=SHA1&digits=6&period=30'));

  const codes = C.generateRecoveryCodes(8);
  assert.equal(codes.length, 8);
  assert.equal(new Set(codes).size, 8);
  codes.forEach((c: string) => assert.match(c, /^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/));
});

test('generateQrMatrix and renderQrSvg produce structurally valid offline QR SVG', () => {
  const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  const uri = C.buildOtpAuthUri({ issuer: 'FinTrack Cloud', account: 'admin', secret });
  const mat = C.generateQrMatrix(uri);
  const n = mat.length;
  assert.ok(n >= 41 && n <= 57 && (n - 17) % 4 === 0, `Unexpected QR size ${n}`);
  for (const [r0, c0] of [[0, 0], [0, n - 7], [n - 7, 0]]) {
    assert.equal(mat[r0][c0], 1);
    assert.equal(mat[r0][c0 + 6], 1);
    assert.equal(mat[r0 + 6][c0], 1);
    assert.equal(mat[r0 + 3][c0 + 3], 1);
    assert.equal(mat[r0 + 1][c0 + 1], 0);
  }
  for (let i = 8; i < n - 8; i++) {
    assert.equal(mat[6][i], i % 2 === 0 ? 1 : 0);
    assert.equal(mat[i][6], i % 2 === 0 ? 1 : 0);
  }
  assert.equal(mat[n - 8][8], 1);

  const svg = C.renderQrSvg(uri, 4);
  assert.ok(svg.startsWith('<svg xmlns="http://www.w3.org/2000/svg"'));
  assert.ok(svg.includes(`viewBox="0 0 ${n + 8} ${n + 8}"`));
  assert.ok(!svg.includes('http://chart'));
});

test('sanitizeForAudit redacts 2FA fields and buildDriveDbPayload strips customFontDataUrl', () => {
  const dirty = {
    twoFactor: { enabled: true, secret: 'TOPSECRET' },
    twoFactorSecret: 'ABC',
    totpSecret: 'DEF',
    recoveryCodes: ['AAAA-BBBB'],
    recoveryCodeHashes: [{ salt: 's', hash: 'h' }],
    googleMapsApiKey: 'AIzaMap',
    safe: 'visible',
  };
  const clean = C.sanitizeForAudit(dirty);
  assert.equal(clean.twoFactor, '[REDACTED]');
  assert.equal(clean.twoFactorSecret, '[REDACTED]');
  assert.equal(clean.totpSecret, '[REDACTED]');
  assert.equal(clean.recoveryCodes, '[REDACTED]');
  assert.equal(clean.recoveryCodeHashes, '[REDACTED]');
  assert.equal(clean.googleMapsApiKey, '[REDACTED]');
  assert.equal(clean.safe, 'visible');

  const payload = C.buildDriveDbPayload({
    updatedAt: '2026-12-28T00:00:00.000Z',
    settings: {
      fontFamily: 'custom_local',
      customFontName: 'MyThaiFont',
      customFontDataUrl: 'data:font/woff2;base64,HUGEDATA',
      weekStart: 'monday',
      geminiApiKey: 'k1',
      googleMapsApiKey: 'k2',
    },
    users: [],
    transactions: [],
    auditLogs: [],
  });
  assert.equal(payload.settings.fontFamily, 'custom_local');
  assert.equal(payload.settings.customFontName, 'MyThaiFont');
  assert.equal(payload.settings.weekStart, 'monday');
  assert.equal(payload.settings.customFontDataUrl, '');
});

test('isValidTimeZone validates IANA timezones safely', () => {
  assert.equal(C.isValidTimeZone('Asia/Bangkok'), true);
  assert.equal(C.isValidTimeZone('Europe/London'), true);
  assert.equal(C.isValidTimeZone('UTC'), true);
  assert.equal(C.isValidTimeZone('Invalid/Zone_XYZ'), false);
  assert.equal(C.isValidTimeZone(''), false);
});

test('getTimezoneDayNight detects day (sun) vs night (moon) accurately across regions', () => {
  // 2026-12-29T05:00:00Z -> Bangkok (UTC+7) is 12:00 (day/sun), London (UTC+0) is 05:00 (night/moon)
  const sample = new Date('2026-12-29T05:00:00Z');
  const bkk = C.getTimezoneDayNight(sample, 'Asia/Bangkok');
  const lon = C.getTimezoneDayNight(sample, 'Europe/London');
  assert.equal(bkk.isDay, true);
  assert.equal(bkk.icon, 'sun');
  assert.equal(bkk.hour, 12);
  assert.equal(lon.isDay, false);
  assert.equal(lon.icon, 'moon');
  assert.equal(lon.hour, 5);

  // Midnight edge case: 2026-12-29T17:00:00Z -> Bangkok is 00:00 (night/moon)
  const mid = C.getTimezoneDayNight(new Date('2026-12-29T17:00:00Z'), 'Asia/Bangkok');
  assert.equal(mid.isDay, false);
  assert.equal(mid.icon, 'moon');
  assert.equal(mid.hour, 0);
});

test('formatClockEntry formats UTC and regional times with optional date and seconds', () => {
  const sample = new Date('2026-12-29T13:05:09Z');
  const utcShort = C.formatClockEntry(sample, 'UTC', 'th', false, true);
  assert.equal(utcShort, '13:05:09');
  const utcNoSec = C.formatClockEntry(sample, 'UTC', 'th', false, false);
  assert.equal(utcNoSec, '13:05');
  const bkkFull = C.formatClockEntry(sample, 'Asia/Bangkok', 'en', true, true);
  assert.ok(bkkFull.includes('20:05:09'), `Expected 20:05:09 in "${bkkFull}"`);
});

test('normalizeClockConfig sanitizes slots, colors, deduplicates IDs, and falls back safely', () => {
  const def = C.normalizeClockConfig(null, 'Asia/Bangkok');
  assert.equal(def.items.length, 2);
  assert.equal(def.items[0].tz, 'Asia/Bangkok');
  assert.equal(def.items[1].tz, 'UTC');

  const custom = C.normalizeClockConfig({
    showDayNightIcon: false,
    floatingBg: '15, 23, 42',
    floatingPos: { x: -50, y: 120 },
    items: [
      { id: 'dup', tz: 'Asia/Tokyo', label: 'Tokyo', slot: 'left', color: '#0008ff', bg: '255, 255, 0' },
      { id: 'dup', tz: 'Europe/Paris', label: 'Paris', slot: 'floating', color: 'bad-color' },
      { id: 'bad', tz: 'Not/A_Zone', label: 'Bad', slot: 'bottom' },
      { id: 'badslot', tz: 'UTC', label: 'UTC', slot: 'mars' },
    ],
  });
  assert.equal(custom.showDayNightIcon, false);
  assert.equal(custom.floatingBg, '#0F172A');
  assert.equal(custom.floatingPos.x, 0);
  assert.equal(custom.floatingPos.y, 120);
  assert.equal(custom.items.length, 3);
  assert.notEqual(custom.items[0].id, custom.items[1].id);
  assert.equal(custom.items[0].slot, 'left');
  assert.equal(custom.items[0].color, '#0008FF');
  assert.equal(custom.items[0].bg, '#FFFF00');
  assert.equal(custom.items[1].slot, 'floating');
  assert.equal(custom.items[1].color, '');
  assert.equal(custom.items[2].slot, 'topbar');
});

test('normalizeStickyRows and computeStickyOffsets stack pinned bars cleanly', () => {
  assert.deepEqual({ ...C.normalizeStickyRows(null) }, {
    topbar: true,
    sessionBar: false,
    tabsBar: false,
    tableHeader: false,
  });

  const allOff = C.computeStickyOffsets({ topbar: false, sessionBar: false, tabsBar: false, tableHeader: false }, { topbar: 56, sessionBar: 36, tabsBar: 44 });
  assert.equal(allOff.totalTopOffset, 0);

  const stack = C.computeStickyOffsets(
    { topbar: true, sessionBar: true, tabsBar: true, tableHeader: true },
    { tzDockTop: 28, topbar: 56, sessionBar: 36, tabsBar: 44 }
  );
  assert.equal(stack.topbarTop, 28);
  assert.equal(stack.sessionTop, 84);
  assert.equal(stack.tabsTop, 120);
  assert.equal(stack.totalTopOffset, 164);

  const skipMiddle = C.computeStickyOffsets(
    { topbar: true, sessionBar: false, tabsBar: true, tableHeader: false },
    { topbar: 56, sessionBar: 36, tabsBar: 44 }
  );
  assert.equal(skipMiddle.tabsTop, 56);
  assert.equal(skipMiddle.totalTopOffset, 100);
});

test('getDateIsoInZone returns the local calendar date across timezone boundaries', () => {
  // 2026-12-30T01:00:00Z -> Bangkok (UTC+7) is Wednesday 2026-12-30 08:00; New York (UTC-5) is Tuesday 2026-12-29 20:00
  const instant = new Date('2026-12-30T01:00:00Z');
  assert.equal(C.getDateIsoInZone(instant, 'Asia/Bangkok'), '2026-12-30');
  assert.equal(C.getWeekdayIndex(instant, 'Asia/Bangkok'), 3); // Wednesday
  assert.equal(C.getDateIsoInZone(instant, 'America/New_York'), '2026-12-29');
  assert.equal(C.getWeekdayIndex(instant, 'America/New_York'), 2); // Tuesday
});

test('formatClockEntry honors dateFormat and normalizeClockConfig persists colorByWeekday & dateFormat', () => {
  const instant = new Date('2026-09-02T18:05:09Z'); // Bangkok: Thu 2026-09-03 01:05:09; NY: Wed 2026-09-02 14:05:09
  assert.equal(C.formatClockEntry(instant, 'Asia/Bangkok', 'th', true, true, 'th_short'), 'พฤ. 3/9/69 01:05:09');
  assert.equal(C.formatClockEntry(instant, 'America/New_York', 'en', true, false, 'us_short'), 'Wed. 9/2/2026 14:05');
  assert.equal(C.formatClockEntry(instant, 'UTC', 'en', true, true, 'iso'), '2026-09-02 18:05:09');
  assert.equal(C.formatClockEntry(instant, 'UTC', 'en', false, true, 'iso'), '18:05:09');

  const def = C.normalizeClockConfig(null, 'Asia/Bangkok');
  assert.equal(def.colorByWeekday, true);
  assert.equal(def.dateFormat, 'default');

  const custom = C.normalizeClockConfig({ colorByWeekday: false, dateFormat: 'th_short' }, 'Asia/Bangkok');
  assert.equal(custom.colorByWeekday, false);
  assert.equal(custom.dateFormat, 'th_short');
});

test('reorderArray moves items forward/backward safely without mutating the source', () => {
  const orig = ['a', 'b', 'c', 'd'];
  assert.deepEqual(Array.from(C.reorderArray(orig, 3, 0)), ['d', 'a', 'b', 'c']);
  assert.deepEqual(Array.from(C.reorderArray(orig, 0, 2)), ['b', 'c', 'a', 'd']);
  assert.deepEqual(Array.from(C.reorderArray(orig, 1, 99)), ['a', 'c', 'd', 'b']);
  assert.deepEqual(Array.from(C.reorderArray(orig, 2, -5)), ['c', 'a', 'b', 'd']);
  assert.deepEqual(Array.from(C.reorderArray(orig, 99, 0)), ['a', 'b', 'c', 'd']);
  assert.deepEqual(orig, ['a', 'b', 'c', 'd']);
});

test('buildItemSuggestions ranks exact matches and frequency, separates distinct variants, and preserves details/units/location', () => {
  const txs = [
    {
      id: 't1', date: '2026-12-01', type: 'expense', category: 'อาหารและเครื่องดื่ม',
      title: 'กาแฟเย็น', baseTitle: 'กาแฟเย็น', amount: 65, details: 'หวานน้อย',
      units: [{ label: 'แก้ว', qty: '1', unit: 'แก้ว' }],
      location: { place: 'Amazon', lat: 13.75, lng: 100.5, mapsUrl: 'https://www.google.com/maps?q=13.75,100.5' },
      deleted: false,
    },
    {
      id: 't2', date: '2026-12-10', type: 'expense', category: 'อาหารและเครื่องดื่ม',
      title: 'กาแฟเย็น', baseTitle: 'กาแฟเย็น', amount: 65, details: 'หวานน้อย',
      units: [{ label: 'แก้ว', qty: '1', unit: 'แก้ว' }],
      location: { place: 'Amazon', lat: 13.75, lng: 100.5, mapsUrl: 'https://www.google.com/maps?q=13.75,100.5' },
      deleted: false,
    },
    {
      id: 't3', date: '2026-12-15', type: 'expense', category: 'อาหารและเครื่องดื่ม',
      title: 'กาแฟเย็น', baseTitle: 'กาแฟเย็น', amount: 120, details: 'ไม่หวาน',
      units: [],
      location: { place: 'Starbucks', lat: 13.7462, lng: 100.5347, mapsUrl: '' },
      deleted: false,
    },
    {
      id: 't4', date: '2026-12-18', type: 'expense', category: 'อาหารและเครื่องดื่ม',
      title: 'กาแฟเย็นปั่น', baseTitle: 'กาแฟเย็นปั่น', amount: 85, details: 'โต๊ะ 4',
      units: [], location: null, deleted: false,
    },
    {
      id: 't5', date: '2026-12-20', type: 'expense', category: 'อาหารและเครื่องดื่ม',
      title: 'กาแฟเย็น', amount: 999, details: 'deleted item', units: [], location: null, deleted: true,
    },
  ];

  const exact = C.buildItemSuggestions(txs, 'กาแฟเย็น', 10);
  assert.equal(exact.length, 3);
  assert.equal(exact[0].exactMatch, true);
  assert.equal(exact[0].count, 2);
  assert.equal(exact[0].amount, 65);
  assert.equal(exact[0].lastDate, '2026-12-10');
  assert.equal(exact[0].details, 'หวานน้อย');
  assert.equal(exact[0].units.length, 1);
  assert.equal(exact[0].location.place, 'Amazon');
  assert.equal(exact[0].location.lat, 13.75);
  assert.equal(exact[1].exactMatch, true);
  assert.equal(exact[1].amount, 120);
  assert.equal(exact[1].location.place, 'Starbucks');
  assert.equal(exact[2].exactMatch, false);
  assert.equal(exact[2].title, 'กาแฟเย็นปั่น');

  // Matching by details when query >= 2 chars
  const byDet = C.buildItemSuggestions(txs, 'โต๊ะ 4', 10);
  assert.equal(byDet.length, 1);
  assert.equal(byDet[0].title, 'กาแฟเย็นปั่น');

  // Empty query returns frequent/recent items excluding deleted
  const all = C.buildItemSuggestions(txs, '', 10);
  assert.equal(all.length, 3);
  assert.equal(all[0].count, 2);
});

test('formatByteSize formats bytes, KB, MB, and GB cleanly with edge cases', () => {
  assert.equal(C.formatByteSize(0), '0 B');
  assert.equal(C.formatByteSize(-10), '0 B');
  assert.equal(C.formatByteSize(512), '512 B');
  assert.equal(C.formatByteSize(1024), '1.00 KB');
  assert.equal(C.formatByteSize(5 * 1024 * 1024), '5.00 MB');
  assert.equal(C.formatByteSize(2.5 * 1024 * 1024 * 1024), '2.50 GB');
  assert.equal(C.formatByteSize('bad'), '0 B');
});

test('normalizeFavoriteItem, findFavoriteConflict, and restoreFavoriteItem handle CRUD, conflicts, and timestamps', () => {
  const now = '2026-12-30T10:00:00.000Z';
  const norm = C.normalizeFavoriteItem({
    title: '  กาแฟเย็น 2 แก้ว  ',
    details: 'หวานน้อย',
    category: 'อาหารและเครื่องดื่ม',
    type: 'expense',
    amount: '120.5',
    locationName: 'สยามพารากอน',
    lat: '13.74621234',
    lng: '100.53478912',
  }, now);
  assert.equal(norm.title, 'กาแฟเย็น 2 แก้ว');
  assert.equal(norm.lat, 13.746212);
  assert.equal(norm.lng, 100.534789);
  assert.equal(norm.amount, 120.5);
  assert.equal(norm.mapsUrl, 'https://www.google.com/maps?q=13.746212,100.534789');
  assert.equal(norm.createdAt, now);
  assert.equal(norm.updatedAt, now);
  assert.equal(norm.restoredAt, null);
  assert.equal(norm.deleted, false);

  const active = {
    id: 'fav-1', title: 'กาแฟเย็น 2 แก้ว', details: 'หวานน้อย',
    category: 'อาหารและเครื่องดื่ม', type: 'expense', amount: 120,
    locationName: 'สยามพารากอน', lat: 13.7462, lng: 100.5347,
    createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T00:00:00.000Z',
    restoredAt: null, deleted: false, deletedAt: null,
  };
  const delExact = { ...active, id: 'fav-2', deleted: true, deletedAt: '2026-12-10T00:00:00.000Z' };
  const delDiff = { ...active, id: 'fav-3', title: '  กาแฟเย็น   2 แก้ว ', details: 'ไม่หวาน', amount: 130, deleted: true, deletedAt: '2026-12-12T00:00:00.000Z' };
  const delNoConflict = { ...active, id: 'fav-4', title: 'ค่าทางด่วน', deleted: true, deletedAt: '2026-12-15T00:00:00.000Z' };

  const cExact = C.findFavoriteConflict([active, delExact], delExact);
  assert.ok(cExact);
  assert.equal(cExact.match.id, 'fav-1');
  assert.equal(cExact.exactMatch, true);

  const cDiff = C.findFavoriteConflict([active, delDiff], delDiff);
  assert.ok(cDiff);
  assert.equal(cDiff.match.id, 'fav-1');
  assert.equal(cDiff.exactMatch, false);

  assert.equal(C.findFavoriteConflict([active, delNoConflict], delNoConflict), null);
  assert.equal(C.findFavoriteConflict([delExact, delDiff], delExact), null);

  // Overwrite merges into existing active row, removes deleted duplicate, sets restoredAt
  const tRestore = '2026-12-30T12:00:00.000Z';
  const rOver = C.restoreFavoriteItem([active, delDiff], 'fav-3', 'overwrite', 'fav-1', tRestore);
  assert.equal(rOver.overwritten, true);
  assert.equal(rOver.favorites.length, 1);
  assert.equal(rOver.favorites[0].id, 'fav-1');
  assert.equal(rOver.favorites[0].details, 'ไม่หวาน');
  assert.equal(rOver.favorites[0].amount, 130);
  assert.equal(rOver.favorites[0].restoredAt, tRestore);
  assert.equal(rOver.favorites[0].deleted, false);

  // Keep both retains both active rows and sets restoredAt on the restored row
  const rBoth = C.restoreFavoriteItem([active, delDiff], 'fav-3', 'both', 'fav-1', tRestore);
  assert.equal(rBoth.overwritten, false);
  assert.equal(rBoth.favorites.length, 2);
  const restoredItem = rBoth.favorites.find((x: { id: string }) => x.id === 'fav-3');
  assert.equal(restoredItem.deleted, false);
  assert.equal(restoredItem.deletedAt, null);
  assert.equal(restoredItem.restoredAt, tRestore);
});

test('buildExportHistoryRecord computes totals, date bounds, metadata, and caps snapshot items at 500', () => {
  const big = Array.from({ length: 505 }, (_, i) => ({
    id: 'tx-' + i,
    date: i === 0 ? '2026-01-05' : (i === 504 ? '2026-12-28' : '2026-06-15'),
    time: '09:00',
    title: 'รายการ ' + i,
    details: 'รายละเอียด',
    category: 'อาหาร',
    type: i % 2 === 0 ? 'income' : 'expense',
    amount: i % 2 === 0 ? 100 : 40,
    location: { place: 'BKK', lat: 13.75, lng: 100.5 },
    attachments: [{ name: 'slip.png' }],
  }));
  const rec = C.buildExportHistoryRecord({
    format: 'PDF',
    fileName: 'fintrack-export-2026-12-30.locked.pdf',
    source: 'filtered',
    protected: true,
    filterSummary: 'ประเภท: ทั้งหมด',
    columns: ['date', 'title', 'amount'],
    exportOptions: { showTitle: true, showTotals: true },
    exportedBy: 'admin',
    byteSize: 24500,
    items: big,
  });
  assert.equal(rec.itemCount, 505);
  assert.equal(rec.items.length, 500);
  assert.equal(rec.truncated, true);
  assert.equal(rec.protected, true);
  assert.equal(rec.dateMin, '2026-01-05');
  assert.equal(rec.dateMax, '2026-12-28');
  assert.equal(rec.totalIncome, 253 * 100);
  assert.equal(rec.totalExpense, 252 * 40);
  assert.equal(rec.net, 25300 - 10080);
  assert.equal(rec.byteSize, 24500);
  assert.deepEqual(Array.from(rec.items[0].attachments), ['slip.png']);
});

test('md5Bytes matches RFC 1321 test vectors and rc4Bytes round-trips symmetrically', () => {
  const enc = new TextEncoder();
  const toHex = (b: Uint8Array) => Array.from(b).map((x) => x.toString(16).padStart(2, '0')).join('');
  assert.equal(toHex(C.md5Bytes(enc.encode(''))), 'd41d8cd98f00b204e9800998ecf8427e');
  assert.equal(toHex(C.md5Bytes(enc.encode('abc'))), '900150983cd24fb0d6963f7d28e17f72');
  assert.equal(toHex(C.md5Bytes(enc.encode('message digest'))), 'f96b697d7cb7938d525a2f31aaf161d0');

  const key = enc.encode('FinTrackSecretKey');
  const plain = enc.encode('ทดสอบภาษาไทยและตัวเลข 12345.67');
  const cipher = C.rc4Bytes(key, plain);
  assert.notDeepEqual(Array.from(cipher), Array.from(plain));
  const decrypted = C.rc4Bytes(key, cipher);
  assert.equal(new TextDecoder().decode(decrypted), 'ทดสอบภาษาไทยและตัวเลข 12345.67');
});

test('buildPdfFromJpegPages creates valid plain and 128-bit RC4 encrypted PDF 1.4 with decryptable streams', () => {
  const fakeJpeg = new Uint8Array([0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0xFF, 0xD9]);
  const fileId = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
  const page = { jpegBytes: fakeJpeg, widthPx: 1240, heightPx: 1754 };

  const plainPdf = C.buildPdfFromJpegPages([page], '', fileId);
  const plainText = new TextDecoder('latin1').decode(plainPdf);
  assert.ok(plainText.startsWith('%PDF-1.4\n'));
  assert.ok(!plainText.includes('/Encrypt'));
  assert.ok(plainText.includes('q 595.28 0 0 841.89 0 0 cm /Im0 Do Q'));
  assert.ok(plainText.endsWith('%%EOF\n'));

  const pw = 'Secret123!';
  const encPdf = C.buildPdfFromJpegPages([page], pw, fileId);
  const encText = new TextDecoder('latin1').decode(encPdf);
  assert.ok(encText.startsWith('%PDF-1.4\n'));
  assert.ok(encText.includes('/Filter /Standard /V 2 /R 3 /Length 128'));
  assert.ok(encText.includes('/Encrypt 6 0 R'));
  assert.ok(!encText.includes('q 595.28 0 0 841.89 0 0 cm /Im0 Do Q'));

  // Validate xref byte offsets point directly to each object header
  const xrefIdx = encText.indexOf('\nxref\n');
  assert.ok(xrefIdx > 0);
  const xrefLines = encText.slice(xrefIdx + 6).split('\n');
  const count = Number(xrefLines[0].split(' ')[1]);
  assert.equal(count, 7); // 0..6 (Catalog, Pages, Page, Image, Content, Encrypt)
  for (let objId = 1; objId < count; objId++) {
    const off = Number(xrefLines[1 + objId].slice(0, 10));
    assert.ok(encText.slice(off, off + 10).startsWith(objId + ' 0 obj\n'), `xref offset for obj ${objId} invalid`);
  }

  // Decrypt object 5 (content stream) and verify exact plaintext
  const obj5Off = Number(xrefLines[1 + 5].slice(0, 10));
  const streamStart = encText.indexOf('stream\n', obj5Off) + 7;
  const streamEnd = encText.indexOf('\nendstream', streamStart);
  const rawCipherStream = encPdf.slice(streamStart, streamEnd);
  const sec = C.computePdfEncryptionParams(pw, pw + '#ftowner', fileId, -4);
  const decryptedCnt = C.encryptPdfObjectBytes(rawCipherStream, 5, 0, sec.encKey);
  assert.equal(new TextDecoder().decode(decryptedCnt), 'q 595.28 0 0 841.89 0 0 cm /Im0 Do Q');
});

test('buildEncryptedHtmlVault escapes HTML and prevents script tag breakout', () => {
  const html = C.buildEncryptedHtmlVault(
    { salt: 'AA==', iv: 'BB==', ciphertext: '</script><script>alert(1)</script>', iterations: 150000 },
    'test<img src=x>.csv',
    'text/csv',
    '<b>FinTrack</b>',
    'th'
  );
  assert.ok(html.includes('&lt;b&gt;FinTrack&lt;/b&gt;'));
  assert.ok(html.includes('test&lt;img src=x&gt;.csv'));
  assert.ok(!html.includes('</script><script>alert(1)</script>'));
  assert.ok(html.includes('\\u003c/script>'));
});

test('buildDriveDbPayload includes favorites and exportHistory bounded safely', () => {
  const payload = C.buildDriveDbPayload({
    schemaVersion: 2,
    settings: {},
    categories: [],
    transactions: [],
    favorites: [{ id: 'fav-1', title: 'กาแฟ' }],
    exportHistory: Array.from({ length: 205 }, (_, i) => ({ id: 'exp-' + i })),
    audit: [],
    users: [],
  });
  assert.equal(payload.favorites.length, 1);
  assert.equal(payload.favorites[0].title, 'กาแฟ');
  assert.equal(payload.exportHistory.length, 200);
});

test('clampFontScale defaults invalid values to 1 and clamps between 0.85 and 1.35', () => {
  assert.equal(C.clampFontScale(undefined), 1);
  assert.equal(C.clampFontScale(0), 1);
  assert.equal(C.clampFontScale(-2), 1);
  assert.equal(C.clampFontScale('abc'), 1);
  assert.equal(C.clampFontScale(0.5), 0.85);
  assert.equal(C.clampFontScale(1.8), 1.35);
  assert.equal(C.clampFontScale(1.154), 1.15);
  assert.equal(C.clampFontScale('1.25'), 1.25);
});

test('sortFavoritesByOrder and moveFavoriteOrder reorder active items without touching deleted items', () => {
  const list = [
    { id: 'f1', title: 'A', sortOrder: 2, createdAt: '2026-12-01T00:00:00Z', deleted: false },
    { id: 'f2', title: 'B', sortOrder: 0, createdAt: '2026-12-02T00:00:00Z', deleted: false },
    { id: 'f3', title: 'C', sortOrder: 1, createdAt: '2026-12-03T00:00:00Z', deleted: false },
    { id: 'fd', title: 'Deleted', sortOrder: 9, createdAt: '2026-12-04T00:00:00Z', deleted: true },
  ];
  const sorted = C.sortFavoritesByOrder(list.filter((x) => !x.deleted));
  assert.deepEqual(sorted.map((x: { id: string }) => x.id), ['f2', 'f3', 'f1']);

  const moved = C.moveFavoriteOrder(list, 'f1', 0);
  const activeIds = moved.favorites.filter((x: { deleted: boolean }) => !x.deleted).map((x: { id: string }) => x.id);
  assert.deepEqual(activeIds, ['f1', 'f2', 'f3']);
  assert.deepEqual(
    moved.favorites.filter((x: { deleted: boolean }) => !x.deleted).map((x: { sortOrder: number }) => x.sortOrder),
    [0, 1, 2]
  );
  const deletedItem = moved.favorites.find((x: { id: string }) => x.id === 'fd');
  assert.equal(deletedItem.sortOrder, 9);
  assert.ok(moved.changed.length >= 2);
  // Original array not mutated
  assert.equal(list[0].sortOrder, 2);

  const noop = C.moveFavoriteOrder(list, 'missing-id', 0);
  assert.equal(noop.changed.length, 0);
});

test('recordFavoriteUsage increments usageCount and sets lastUsedAt cleanly', () => {
  const ts = '2026-12-31T08:30:00.000Z';
  const items = [
    { id: 'f1', title: 'Coffee', usageCount: 2, lastUsedAt: '2026-12-30T08:00:00.000Z' },
    { id: 'f2', title: 'Lunch', usageCount: 0, lastUsedAt: null },
  ];
  const res = C.recordFavoriteUsage(items, 'f1', ts);
  assert.equal(res.updatedItem.usageCount, 3);
  assert.equal(res.updatedItem.lastUsedAt, ts);
  assert.equal(res.favorites[1].usageCount, 0);
  assert.equal(res.favorites[1].lastUsedAt, null);
  // Original not mutated
  assert.equal(items[0].usageCount, 2);

  const first = C.recordFavoriteUsage(items, 'f2', ts);
  assert.equal(first.updatedItem.usageCount, 1);
  assert.equal(first.updatedItem.lastUsedAt, ts);

  const missing = C.recordFavoriteUsage(items, 'nope', ts);
  assert.equal(missing.updatedItem, null);
});

test('buildCloudWorkspacePayload syncs keys, accounts, categories, and fontScale while stripping heavy/gemini fields', () => {
  const payload = C.buildCloudWorkspacePayload({
    schemaVersion: 2,
    settings: {
      fontSizeScale: 1.8,
      fontFamily: 'Kanit',
      googleClientId: '123.apps.googleusercontent.com',
      googleMapsApiKey: 'AIzaMapsKey123',
      customFontDataUrl: 'data:font/woff2;base64,HUGE',
      geminiApiKey: 'AIzaGeminiSecret',
      optionalUndef: undefined,
    },
    categories: { income: ['เงินเดือน'], expense: ['อาหาร'] },
    users: [{ id: 'u1', username: 'admin', role: 'admin', unused: undefined }],
  }, 'uid-abc', 'Admin (admin)');

  assert.equal(payload.ownerId, 'uid-abc');
  assert.equal(payload.settings.fontSizeScale, 1.35);
  assert.equal(payload.settings.googleClientId, '123.apps.googleusercontent.com');
  assert.equal(payload.settings.googleMapsApiKey, 'AIzaMapsKey123');
  assert.equal(payload.settings.customFontDataUrl, '');
  assert.equal(payload.settings.geminiApiKey, '');
  assert.equal('optionalUndef' in payload.settings, false);
  assert.equal('unused' in payload.users[0], false);
  assert.deepEqual(Array.from(payload.categories.income), ['เงินเดือน']);
});

test('buildCloudTransactionPayload strips base64 dataUrl into attachmentsMeta and validates bounds', () => {
  const tx = C.buildCloudTransactionPayload({
    id: 'tx-1',
    date: 'not-a-date',
    time: '09:30',
    type: 'expense',
    category: 'Food',
    title: 'กาแฟ',
    amount: -50,
    attachments: [
      { id: 'a1', name: 'slip.png', mime: 'image/png', size: 4200, dataUrl: 'data:image/png;base64,SECRETBIG', driveFileId: 'drv-1', drivePath: '/FinTrack/a1' },
    ],
    location: { place: 'BKK', lat: 13.75, lng: 100.5, mapsUrl: 'https://maps.google.com/?q=13.75,100.5' },
  }, 'uid-abc');

  assert.equal(tx.ownerId, 'uid-abc');
  assert.equal(tx.date, '2026-01-01');
  assert.equal(tx.amount, 0);
  assert.equal(tx.attachmentsMeta.length, 1);
  assert.equal('dataUrl' in tx.attachmentsMeta[0], false);
  assert.equal(tx.attachmentsMeta[0].driveFileId, 'drv-1');
  assert.equal(tx.location.place, 'BKK');
});

test('buildCloudFavoritePayload and buildCloudExportHistoryPayload produce schema-compliant objects without undefined', () => {
  const fav = C.buildCloudFavoritePayload({
    id: 'fav-1',
    title: 'ทางด่วน',
    type: 'expense',
    amount: 50,
    sortOrder: 3,
    usageCount: 7,
    lastUsedAt: '2026-12-31T01:00:00Z',
    lat: 13.7,
    lng: 100.5,
  }, 'uid-abc');
  assert.equal(fav.ownerId, 'uid-abc');
  assert.equal(fav.sortOrder, 3);
  assert.equal(fav.usageCount, 7);
  assert.equal(fav.lastUsedAt, '2026-12-31T01:00:00Z');
  assert.equal(Object.values(fav).some((v) => v === undefined), false);

  const hist = C.buildCloudExportHistoryPayload({
    exportedAt: '2026-12-31T02:00:00Z',
    format: 'PDF',
    fileName: 'report.pdf',
    source: 'filtered',
    protected: true,
    itemCount: 2,
    totalIncome: 100,
    totalExpense: 50,
    net: 50,
    items: [{ id: 't1', extra: undefined }],
  }, 'uid-abc');
  assert.equal(hist.ownerId, 'uid-abc');
  assert.equal(hist.protected, true);
  assert.equal('extra' in hist.items[0], false);
  assert.equal(Object.values(hist).some((v) => v === undefined), false);
});

test('parseSafeAmount parses comma strings and clamps invalid/negative values safely', () => {
  assert.equal(C.parseSafeAmount(1500.5), 1500.5);
  assert.equal(C.parseSafeAmount('18,500.75'), 18500.75);
  assert.equal(C.parseSafeAmount('  42,000  '), 42000);
  assert.equal(C.parseSafeAmount(-500), 0);
  assert.equal(C.parseSafeAmount('invalid'), 0);
  assert.equal(C.parseSafeAmount(null), 0);
  assert.equal(C.parseSafeAmount(9e15), 1e12);
});

test('resolveCategories and buildCloudWorkspacePayload never produce empty income or expense categories', () => {
  const fromEmpty = C.resolveCategories({ income: [], expense: [] }, { income: ['เงินเดือน'], expense: ['อาหาร'] });
  assert.deepEqual(Array.from(fromEmpty.income), ['เงินเดือน']);
  assert.deepEqual(Array.from(fromEmpty.expense), ['อาหาร']);

  const fromNull = C.resolveCategories(null, null);
  assert.ok(fromNull.income.length >= 4);
  assert.ok(fromNull.expense.length >= 4);

  const custom = C.resolveCategories({ income: ['โบนัส', 'โบนัส', '  '], expense: [] }, null);
  assert.deepEqual(Array.from(custom.income), ['โบนัส']);
  assert.ok(custom.expense.length >= 4);

  const payload = C.buildCloudWorkspacePayload({ settings: {}, users: [] }, 'uid-1', 'admin');
  assert.ok(payload.categories.income.length >= 4);
  assert.ok(payload.categories.expense.length >= 4);
});

test('mergeCloudSettings protects local Google Maps API Key & Client ID from empty remote wipes and syncs non-empty remote values', () => {
  const defaults = {
    googleMapsApiKey: '',
    googleClientId: '',
    geminiApiKey: '',
    customFontDataUrl: '',
    fontSizeScale: 1,
    shortcuts: { undo: 'Ctrl+Z', redo: 'Ctrl+Y' },
    customColors: { accent: '#0d9488', weekdays: { sun: '#dc2626', mon: '#ca8a04' } },
  };
  // Case 1: main device has real keys, remote Firestore has empty strings -> KEEP local and set needsHeal = true
  const healRes = C.mergeCloudSettings(
    defaults,
    { googleMapsApiKey: 'AIzaRealMainKey', googleClientId: '123.apps.googleusercontent.com', geminiApiKey: 'gem-local' },
    { googleMapsApiKey: '', googleClientId: '', fontSizeScale: 1.2, shortcuts: { undo: 'Cmd+Z' } }
  );
  assert.equal(healRes.settings.googleMapsApiKey, 'AIzaRealMainKey');
  assert.equal(healRes.settings.googleClientId, '123.apps.googleusercontent.com');
  assert.equal(healRes.settings.geminiApiKey, 'gem-local');
  assert.equal(healRes.settings.fontSizeScale, 1.2);
  assert.equal(healRes.settings.shortcuts.undo, 'Cmd+Z');
  assert.equal(healRes.settings.shortcuts.redo, 'Ctrl+Y');
  assert.equal(healRes.needsHeal, true);

  // Case 2: second device has empty keys, remote Firestore has real keys -> PULL remote and needsHeal = false
  const dev2Res = C.mergeCloudSettings(
    defaults,
    { googleMapsApiKey: '', googleClientId: '' },
    { googleMapsApiKey: 'AIzaRealMainKey', googleClientId: '123.apps.googleusercontent.com', customColors: { weekdays: { sun: '#ff0000' } } }
  );
  assert.equal(dev2Res.settings.googleMapsApiKey, 'AIzaRealMainKey');
  assert.equal(dev2Res.settings.googleClientId, '123.apps.googleusercontent.com');
  assert.equal(dev2Res.settings.customColors.weekdays.sun, '#ff0000');
  assert.equal(dev2Res.settings.customColors.weekdays.mon, '#ca8a04');
  assert.equal(dev2Res.needsHeal, false);
});

test('mergeCloudCollection preserves Google Drive income transactions when remote Firestore is empty or partial', () => {
  const driveLocal = [
    { id: 'tx-inc-1', type: 'income', amount: 42000, title: 'เงินเดือน' },
    { id: 'tx-inc.2', type: 'income', amount: 18500, title: 'ฟรีแลนซ์' },
  ];
  // Empty remote on initial connect must NOT wipe local Drive data
  const emptyRes = C.mergeCloudCollection(driveLocal, [], { seenRemoteIds: new Set() });
  assert.equal(emptyRes.merged.length, 2);
  assert.equal(emptyRes.needsUpload, true);
  assert.equal(emptyRes.missingRemoteItems.length, 2);

  // Partial remote merges both and flags only missing local-only Drive item for upload (dot normalized to _ via safeDocId)
  const partialRes = C.mergeCloudCollection(
    driveLocal,
    [{ id: 'tx-inc_2', type: 'income', amount: 18500, title: 'ฟรีแลนซ์ (cloud)' }],
    { seenRemoteIds: new Set() }
  );
  assert.equal(partialRes.merged.length, 2);
  assert.equal(partialRes.missingRemoteItems.length, 1);
  assert.equal(partialRes.missingRemoteItems[0].id, 'tx-inc-1');

  // If an ID was previously seen in remote and then removed live, it should be dropped
  const deletedLive = C.mergeCloudCollection(
    [{ id: 'fav-1', title: 'Old' }, { id: 'fav-2', title: 'Keep' }],
    [{ id: 'fav-2', title: 'Keep' }],
    { seenRemoteIds: new Set(['fav-1', 'fav-2']) }
  );
  assert.deepEqual(Array.from(deletedLive.merged.map((x: { id: string }) => x.id)), ['fav-2']);
  assert.equal(deletedLive.needsUpload, false);
});

test('buildCloudTransactionPayload parses comma amounts and strips non-object units/attachments', () => {
  const tx = C.buildCloudTransactionPayload({
    id: 'tx-dirty',
    date: '2026-12-31',
    type: 'income',
    title: 'เงินเดือน',
    amount: '42,000.50',
    units: ['bad-string', null, { label: 'งวด', qty: 1, unit: 'เดือน' }],
    attachments: ['bad', { id: 'a1', name: 'slip.png', size: '1,024', dataUrl: 'data:image/png;base64,AAA' }],
  }, 'uid-1');
  assert.equal(tx.amount, 42000.5);
  assert.equal(tx.type, 'income');
  assert.equal(tx.units.length, 1);
  assert.equal(tx.units[0].label, 'งวด');
  assert.equal(tx.attachmentsMeta.length, 1);
  assert.equal(tx.attachmentsMeta[0].size, 1024);
  assert.equal('dataUrl' in tx.attachmentsMeta[0], false);
});

test('recordFavoriteUsage increments only active favorites and skips deleted entries', () => {
  const list = [
    { id: 'f-active', title: 'กาแฟ', usageCount: 2, lastUsedAt: null, deleted: false },
    { id: 'f-del', title: 'น้ำแข็ง', usageCount: 1, lastUsedAt: null, deleted: true },
  ];
  const rDel = C.recordFavoriteUsage(list, 'f-del', '2026-12-31T10:00:00.000Z');
  assert.equal(rDel.updatedItem, null);
  assert.equal(rDel.favorites[1].usageCount, 1);

  const rAct = C.recordFavoriteUsage(list, 'f-active', '2026-12-31T10:05:00.000Z');
  assert.ok(rAct.updatedItem);
  assert.equal(rAct.updatedItem.usageCount, 3);
  assert.equal(rAct.updatedItem.lastUsedAt, '2026-12-31T10:05:00.000Z');
  assert.equal(rAct.favorites[0].usageCount, 3);
});

test('resetFavoriteUsage clears usageCount and lastUsedAt for the target item only without mutating source', () => {
  const list = [
    { id: 'f-1', title: 'กาแฟ', usageCount: 5, lastUsedAt: '2026-12-31T08:00:00.000Z', updatedAt: '2026-12-01T00:00:00.000Z', deleted: false },
    { id: 'f-2', title: 'น้ำแข็ง', usageCount: 2, lastUsedAt: '2026-12-31T09:00:00.000Z', updatedAt: '2026-12-01T00:00:00.000Z', deleted: false },
    { id: 'f-3', title: 'ว่าง', usageCount: 0, lastUsedAt: null, deleted: false },
  ];
  const r1 = C.resetFavoriteUsage(list, 'f-1');
  assert.ok(r1.updatedItem);
  assert.equal(r1.updatedItem.usageCount, 0);
  assert.equal(r1.updatedItem.lastUsedAt, null);
  assert.equal(r1.updatedItem.updatedAt, '2026-12-01T00:00:00.000Z');
  assert.equal(r1.favorites[1].usageCount, 2);
  assert.equal(list[0].usageCount, 5); // original untouched

  const rNoop = C.resetFavoriteUsage(list, 'f-3');
  assert.equal(rNoop.updatedItem, null);
});

test('calcUnitsTotalPrice sums sub-item prices accurately and skips empty/invalid entries', () => {
  const empty = C.calcUnitsTotalPrice([
    { label: 'เอสเปรสโซเย็น', price: '', qty: '1', unit: 'แก้ว' },
    { label: 'น้ำแข็ง', price: null, qty: '1', unit: 'ถุง' },
  ]);
  assert.equal(empty.hasAnyPrice, false);
  assert.equal(empty.total, 0);
  assert.equal(empty.pricedCount, 0);

  const cafe = C.calcUnitsTotalPrice([
    { label: 'เอสเปรสโซเย็น หวานปกติ', price: '60', qty: '1', unit: 'แก้ว' },
    { label: 'อเมริกาโน่น้ำส้ม', price: '70', qty: '1', unit: 'แก้ว' },
  ]);
  assert.equal(cafe.hasAnyPrice, true);
  assert.equal(cafe.total, 130);
  assert.equal(cafe.pricedCount, 2);

  const decimals = C.calcUnitsTotalPrice([
    { label: 'A', price: '60.1', qty: '1', unit: 'แก้ว' },
    { label: 'B', price: '70.2', qty: '1', unit: 'แก้ว' },
    { label: 'C', price: '-5', qty: '1', unit: 'แก้ว' },
    { label: 'D', price: 'bad', qty: '1', unit: 'แก้ว' },
  ]);
  assert.equal(decimals.total, 130.3);
  assert.equal(decimals.pricedCount, 2);
});

test('formatUnitRowText, composeTitleWithBase, splitTxTitleLines, and normalizeSubItemSymbol handle new and legacy items', () => {
  const pairs = [
    { label: 'เอสเปรสโซเย็น หวานปกติ', price: '60', qty: '1', unit: 'แก้ว' },
    { label: 'อเมริกาโน่น้ำส้ม', price: '70', qty: '1', unit: 'แก้ว' },
  ];
  assert.equal(C.formatUnitRowText(pairs[0], 'th'), 'เอสเปรสโซเย็น หวานปกติ 60 บาท 1 แก้ว');
  assert.equal(C.formatUnitRowText(pairs[1], 'en'), 'อเมริกาโน่น้ำส้ม 70 THB 1 แก้ว');

  const fullTitle = C.composeTitleWithBase('Café Amazon', pairs, 'th');
  assert.equal(fullTitle, 'Café Amazon · เอสเปรสโซเย็น หวานปกติ 60 บาท 1 แก้ว, อเมริกาโน่น้ำส้ม 70 บาท 1 แก้ว');

  const splitNew = C.splitTxTitleLines({ title: fullTitle, baseTitle: 'Café Amazon', units: pairs }, 'th');
  assert.equal(splitNew.mainTitle, 'Café Amazon');
  assert.deepEqual(Array.from(splitNew.subLines), [
    'เอสเปรสโซเย็น หวานปกติ 60 บาท 1 แก้ว',
    'อเมริกาโน่น้ำส้ม 70 บาท 1 แก้ว',
  ]);

  // Legacy entry with price typed in label and no baseTitle saved
  const legacyPairs = [
    { label: 'เอสเปรสโซเย็น หวานปกติ 60 บาท', qty: '1', unit: 'แก้ว' },
    { label: 'อเมริกาโน่น้ำส้ม 70 บาท', qty: '1', unit: 'แก้ว' },
  ];
  const legacyTitle = 'Café Amazon · เอสเปรสโซเย็น หวานปกติ 60 บาท 1 แก้ว, อเมริกาโน่น้ำส้ม 70 บาท 1 แก้ว';
  const splitLegacy = C.splitTxTitleLines({ title: legacyTitle, units: legacyPairs }, 'th');
  assert.equal(splitLegacy.mainTitle, 'Café Amazon');
  assert.deepEqual(Array.from(splitLegacy.subLines), [
    'เอสเปรสโซเย็น หวานปกติ 60 บาท 1 แก้ว',
    'อเมริกาโน่น้ำส้ม 70 บาท 1 แก้ว',
  ]);

  // Normal entry with no units
  const plain = C.splitTxTitleLines({ title: 'ค่าทางด่วน', units: [] }, 'th');
  assert.equal(plain.mainTitle, 'ค่าทางด่วน');
  assert.equal(plain.subLines.length, 0);

  // Single-unit item with no separate main title stays as bold main title (no orphan arrow)
  const singleOnly = C.splitTxTitleLines({ title: 'กาแฟเย็น 2 แก้ว', units: [{ label: 'กาแฟเย็น', qty: '2', unit: 'แก้ว' }] }, 'th');
  assert.equal(singleOnly.mainTitle, 'กาแฟเย็น 2 แก้ว');
  assert.equal(singleOnly.subLines.length, 0);

  // Symbol normalization
  assert.equal(C.normalizeSubItemSymbol(''), '↳');
  assert.equal(C.normalizeSubItemSymbol('  ▸  '), '▸');
  assert.equal(C.normalizeSubItemSymbol('1234567890'), '12345678');
});

test('composeTitleSelective includes only checked sub-items and keeps main title clean when none checked', () => {
  const pairs = [
    { label: 'เอสเปรสโซเย็น หวานปกติ', price: '60', qty: '1', unit: 'แก้ว', includeInTitle: false },
    { label: 'อเมริกาโน่น้ำส้ม', price: '70', qty: '1', unit: 'แก้ว', includeInTitle: false },
  ];
  assert.equal(C.composeTitleSelective('Café Amazon', pairs, 'th'), 'Café Amazon');

  const onlyFirst = [
    { ...pairs[0], includeInTitle: true },
    { ...pairs[1], includeInTitle: false },
  ];
  assert.equal(
    C.composeTitleSelective('Café Amazon', onlyFirst, 'th'),
    'Café Amazon · เอสเปรสโซเย็น หวานปกติ 60 บาท 1 แก้ว'
  );

  const both = [
    { ...pairs[0], includeInTitle: true },
    { ...pairs[1], includeInTitle: true },
  ];
  assert.equal(
    C.composeTitleSelective('Café Amazon', both, 'th'),
    'Café Amazon · เอสเปรสโซเย็น หวานปกติ 60 บาท 1 แก้ว, อเมริกาโน่น้ำส้ม 70 บาท 1 แก้ว'
  );
});

test('splitTxTitleLines fixes duplicated legacy/cloud baseTitle === title entries without corrupting unrelated separators', () => {
  const seven = C.splitTxTitleLines({
    title: '7-ELEVEN · PLAYOFF RED 1 ซอง',
    baseTitle: '7-ELEVEN · PLAYOFF RED 1 ซอง',
    units: [{ label: 'PLAYOFF RED', qty: '1', unit: 'ซอง' }],
  }, 'th');
  assert.equal(seven.mainTitle, '7-ELEVEN');
  assert.deepEqual(Array.from(seven.subLines), ['PLAYOFF RED 1 ซอง']);

  const cafe = C.splitTxTitleLines({
    title: 'Café Amazon · เอสเปรสโซเย็น หวานปกติ 60 บาท 1 แก้ว, อเมริกาโน่น้ำส้ม 70 บาท 1 แก้ว',
    baseTitle: 'Café Amazon · เอสเปรสโซเย็น หวานปกติ 60 บาท 1 แก้ว, อเมริกาโน่น้ำส้ม 70 บาท 1 แก้ว',
    units: [
      { label: 'เอสเปรสโซเย็น หวานปกติ', price: '60', qty: '1', unit: 'แก้ว' },
      { label: 'อเมริกาโน่น้ำส้ม', price: '70', qty: '1', unit: 'แก้ว' },
    ],
  }, 'th');
  assert.equal(cafe.mainTitle, 'Café Amazon');
  assert.deepEqual(Array.from(cafe.subLines), [
    'เอสเปรสโซเย็น หวานปกติ 60 บาท 1 แก้ว',
    'อเมริกาโน่น้ำส้ม 70 บาท 1 แก้ว',
  ]);

  const branchNotSub = C.splitTxTitleLines({
    title: '7-ELEVEN · สาขาป่าสัก',
    baseTitle: '7-ELEVEN · สาขาป่าสัก',
    units: [{ label: 'PLAYOFF RED', qty: '1', unit: 'ซอง' }],
  }, 'th');
  assert.equal(branchNotSub.mainTitle, '7-ELEVEN · สาขาป่าสัก');
  assert.deepEqual(Array.from(branchNotSub.subLines), ['PLAYOFF RED 1 ซอง']);
});

test('sub-items propagate to filterTransactions, computeAnalytics grouping, exports, and summarizeAuditEntry', () => {
  const tx1 = {
    id: 't1', date: '2026-12-31', time: '09:00', type: 'expense', category: 'อาหารและเครื่องดื่ม',
    title: 'Café Amazon', baseTitle: 'Café Amazon', details: 'ปตท.ป่าสัก', amount: 130,
    units: [
      { label: 'เอสเปรสโซเย็น หวานปกติ', price: '60', qty: '1', unit: 'แก้ว', includeInTitle: false },
      { label: 'อเมริกาโน่น้ำส้ม', price: '70', qty: '1', unit: 'แก้ว', includeInTitle: false },
    ],
    deleted: false,
  };
  const tx2 = {
    id: 't2', date: '2026-12-30', time: '10:00', type: 'expense', category: 'อาหารและเครื่องดื่ม',
    title: 'Café Amazon · ชาเขียวนม 55 บาท 1 แก้ว', baseTitle: 'Café Amazon · ชาเขียวนม 55 บาท 1 แก้ว',
    details: '', amount: 55,
    units: [{ label: 'ชาเขียวนม', price: '55', qty: '1', unit: 'แก้ว' }],
    deleted: false,
  };

  assert.ok(C.getTxSearchText(tx1, 'th').includes('อเมริกาโน่น้ำส้ม'));
  const filtered = C.filterTransactions([tx1, tx2], { itemQuery: 'อเมริกาโน่' });
  assert.equal(filtered.length, 1);
  assert.equal(filtered[0].id, 't1');

  const analytics = C.computeAnalytics([tx1, tx2], 'title');
  assert.equal(analytics.expenseBreakdown.length, 1);
  assert.equal(analytics.expenseBreakdown[0].label, 'Café Amazon');
  assert.equal(analytics.expenseBreakdown[0].value, 185);

  const plain = C.formatTxTitlePlain(tx1, 'th', '▸');
  assert.equal(plain, 'Café Amazon\n▸ เอสเปรสโซเย็น หวานปกติ 60 บาท 1 แก้ว\n▸ อเมริกาโน่น้ำส้ม 70 บาท 1 แก้ว');

  const csv = C.generateCsv([tx1], ['title', 'amount'], { lang: 'th', subItemSymbol: '↳' });
  assert.ok(csv.includes('↳ เอสเปรสโซเย็น หวานปกติ 60 บาท 1 แก้ว'));
  assert.ok(csv.includes('↳ อเมริกาโน่น้ำส้ม 70 บาท 1 แก้ว'));

  const xml = C.generateSpreadsheetML([tx1], 'Test', ['title', 'amount'], { lang: 'th', subItemSymbol: '•' });
  assert.ok(xml.includes('• อเมริกาโน่น้ำส้ม 70 บาท 1 แก้ว'));

  const auditText = C.summarizeAuditEntry({ action: 'TX_CREATE', after: tx1 });
  assert.ok(auditText.includes('Café Amazon'));
  assert.ok(auditText.includes('2 รายการย่อย'));
  assert.ok(auditText.includes('อเมริกาโน่น้ำส้ม 70 บาท 1 แก้ว'));
});

test('evalSafeMath parses arithmetic (+ - * / parentheses unicode) safely and rejects invalid expressions', () => {
  assert.equal(C.evalSafeMath('60'), 60);
  assert.equal(C.evalSafeMath('60+10'), 70);
  assert.equal(C.evalSafeMath('100-15'), 85);
  assert.equal(C.evalSafeMath('60*3'), 180);
  assert.equal(C.evalSafeMath('60×3'), 180);
  assert.equal(C.evalSafeMath('120/2'), 60);
  assert.equal(C.evalSafeMath('120÷4'), 30);
  assert.equal(C.evalSafeMath('(50+10)*3'), 180);
  assert.equal(C.evalSafeMath('1,200.50 + 99.50'), 1300);
  assert.equal(C.evalSafeMath('10/0'), null);
  assert.equal(C.evalSafeMath('abc'), null);
  assert.equal(C.evalSafeMath(''), null);
  assert.equal(C.evalSafeMath('alert(1)'), null);
  assert.equal(C.evalSafeMath('60+'), null);
});

test('calcUnitLineTotal, calcUnitsTotalPrice, and formatUnitRowText multiply unit price by qty and evaluate math expressions', () => {
  // User's exact example: Espresso 60 baht x 3 cups = 180 baht
  const espresso = { label: 'เอสเปรสโซเย็น หวานปกติ', price: '60', qty: '3', unit: 'แก้ว' };
  const line1 = C.calcUnitLineTotal(espresso);
  assert.ok(line1);
  assert.equal(line1.unitPrice, 60);
  assert.equal(line1.qty, 3);
  assert.equal(line1.hasExplicitQty, true);
  assert.equal(line1.lineTotal, 180);
  assert.equal(
    C.formatUnitRowText(espresso, 'th'),
    'เอสเปรสโซเย็น หวานปกติ 60 บาท × 3 แก้ว = 180 บาท'
  );
  assert.equal(
    C.formatUnitRowText(espresso, 'en'),
    'เอสเปรสโซเย็น หวานปกติ 60 THB × 3 แก้ว = 180 THB'
  );

  // Combined multi-row + math expressions + blank qty (defaults to 1) + fractional qty
  const totals = C.calcUnitsTotalPrice([
    espresso,
    { label: 'อเมริกาโน่น้ำส้ม', price: '50+20', qty: '2', unit: 'แก้ว' },
    { label: 'เค้กแบ่งครึ่ง', price: '180/2', qty: '0.5', unit: 'ชิ้น' },
    { label: 'ขนมปัง', price: '35', qty: '', unit: 'ชิ้น' },
    { label: 'invalid', price: '10/0', qty: '2', unit: 'ชิ้น' },
  ]);
  assert.equal(totals.hasAnyPrice, true);
  assert.equal(totals.pricedCount, 4);
  assert.equal(totals.totalQty, 6.5);
  assert.equal(totals.total, 180 + 140 + 45 + 35); // 400

  // Format with expression price & blank qty
  assert.equal(
    C.formatUnitRowText({ label: 'อเมริกาโน่น้ำส้ม', price: '50+20', qty: '1+1', unit: 'แก้ว' }, 'th'),
    'อเมริกาโน่น้ำส้ม 70 บาท × 2 แก้ว = 140 บาท'
  );
  assert.equal(
    C.formatUnitRowText({ label: 'ขนมปัง', price: '35', qty: '', unit: 'ชิ้น' }, 'th'),
    'ขนมปัง 35 บาท ชิ้น'
  );
});

test('crc32Bytes matches IEEE 802.3 vector and sanitizeSheetName strips Excel-illegal chars', () => {
  const vec = new TextEncoder().encode('123456789');
  assert.equal(C.crc32Bytes(vec), 0xCBF43926);
  assert.equal(C.sanitizeSheetName('FinTrack: [2027/01]*?\\Report Very Long Sheet Name Here'), 'FinTrack 2027 01 Report Very Lo');
  assert.equal(C.sanitizeSheetName('   []*?/\\   '), 'FinTrack');
  assert.equal(C.bytesToBase64(new Uint8Array([0x50, 0x4b, 0x03, 0x04])), 'UEsDBA==');
});

test('generateXlsxBytes produces a valid OOXML ZIP archive with Thai UTF-8, numeric amounts, sub-items, and styles', () => {
  const txs = [
    {
      id: 'x1',
      date: '2027-01-01',
      time: '09:30',
      type: 'expense',
      category: 'อาหารและเครื่องดื่ม',
      title: 'Café Amazon',
      baseTitle: 'Café Amazon',
      details: 'A & B <test> "ok"\x00\x07',
      amount: 180,
      units: [{ label: 'เอสเปรสโซเย็น', price: '60', qty: '3', unit: 'แก้ว' }],
      location: { place: 'ปตท.ป่าสัก', lat: 8.0047, lng: 98.3115 },
      attachments: [{ name: 'slip.jpg', drivePath: 'FinTrack/2027-01/slip.jpg' }],
      deleted: false,
    },
    {
      id: 'x2',
      date: '2027-01-02',
      time: '',
      type: 'income',
      category: 'รายรับ',
      title: 'โอนเงิน',
      details: '',
      amount: 3500.5,
      location: null,
      attachments: [],
      deleted: false,
    },
  ];
  const xlsx = C.generateXlsxBytes(txs, 'รายงานรายรับ–รายจ่าย', ['date', 'type', 'category', 'title', 'details', 'location', 'attachments', 'amount'], {
    lang: 'th',
    subItemSymbol: '↳',
    showTitle: true,
    showSubtitle: true,
    subtitle: 'สรุปประจำเดือน',
    showGeneratedAt: true,
    generatedAtText: '01/01/2570 09:30',
    showTotals: true,
    showFooter: true,
    footerText: 'ผู้จัดทำ: ทดสอบ',
    showSubItems: true,
    showCoords: true,
    orientation: 'landscape',
  });
  assert.ok(xlsx instanceof Uint8Array);
  assert.ok(xlsx.length > 1000);
  // PK\x03\x04 ZIP magic
  assert.equal(xlsx[0], 0x50);
  assert.equal(xlsx[1], 0x4b);
  assert.equal(xlsx[2], 0x03);
  assert.equal(xlsx[3], 0x04);

  const asText = new TextDecoder().decode(xlsx);
  assert.ok(asText.includes('[Content_Types].xml'));
  assert.ok(asText.includes('_rels/.rels'));
  assert.ok(asText.includes('xl/workbook.xml'));
  assert.ok(asText.includes('xl/_rels/workbook.xml.rels'));
  assert.ok(asText.includes('xl/styles.xml'));
  assert.ok(asText.includes('xl/worksheets/sheet1.xml'));
  assert.ok(asText.includes('รายงานรายรับ–รายจ่าย'));
  assert.ok(asText.includes('↳ เอสเปรสโซเย็น 60 บาท × 3 แก้ว = 180 บาท'));
  assert.ok(asText.includes('A &amp; B &lt;test&gt; &quot;ok&quot;'));
  assert.ok(asText.includes('<v>-180.00</v>'));
  assert.ok(asText.includes('<v>3500.50</v>'));
  assert.ok(asText.includes('orientation="landscape"'));
  assert.ok(asText.includes('ผู้จัดทำ: ทดสอบ'));
  // Extract sheet1.xml payload from the ZIP archive and verify control char \x07 was stripped from XML
  assert.ok(!asText.includes('ok"\x00\x07'));
  assert.ok(!asText.includes('ok"\x07'));
  assert.ok(asText.includes('A &amp; B &lt;test&gt; &quot;ok&quot;</t>'));

  // Respect showSubItems: false & showCoords: false
  const compact = C.generateXlsxBytes(txs, 'Compact', ['title', 'location', 'amount'], {
    lang: 'th',
    showSubItems: false,
    showCoords: false,
  });
  const compactText = new TextDecoder().decode(compact);
  assert.ok(!compactText.includes('↳ เอสเปรสโซเย็น'));
  assert.ok(!compactText.includes('>Lat<'));
});

test('buildPdfFromJpegPages supports landscape and portrait A4 MediaBox and vault supports isBase64', () => {
  const fakeJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xff, 0xd9]);
  const landPdf = C.buildPdfFromJpegPages([{ jpegBytes: fakeJpeg, widthPx: 1754, heightPx: 1240 }], '');
  const landStr = new TextDecoder('latin1').decode(landPdf);
  assert.ok(landStr.includes('/MediaBox [0 0 841.89 595.28]'));

  const portPdf = C.buildPdfFromJpegPages([{ jpegBytes: fakeJpeg, widthPx: 1240, heightPx: 1754 }], '');
  const portStr = new TextDecoder('latin1').decode(portPdf);
  assert.ok(portStr.includes('/MediaBox [0 0 595.28 841.89]'));

  const vaultHtml = C.buildEncryptedHtmlVault({ salt: 'AA==', iv: 'AA==', ciphertext: 'AA==', iterations: 1 }, 'report.xlsx', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'Test', 'th');
  assert.ok(vaultHtml.includes('data.isBase64?b64(data.content||""):(data.content||"")'));
});

test('resolveInitialMapView honors form pin, last_viewed, custom, default_bangkok, and 3D mode', () => {
  const formPin = C.resolveInitialMapView(
    { mapStartupMode: 'default_bangkok', mapViewMode: '3d' },
    { lat: 7.9383, lng: 98.3094 },
    { lat: 18.7883, lng: 98.9853, zoom: 14 }
  );
  assert.equal(formPin.source, 'form_pin');
  assert.equal(formPin.lat, 7.9383);
  assert.equal(formPin.tilt, 45);
  assert.equal(formPin.viewMode, '3d');

  const lastV = C.resolveInitialMapView(
    { mapStartupMode: 'last_viewed', mapViewMode: '2d' },
    {},
    { lat: 7.9383, lng: 98.3094, zoom: 15 }
  );
  assert.equal(lastV.source, 'last_viewed');
  assert.equal(lastV.lat, 7.9383);
  assert.equal(lastV.zoom, 15);
  assert.equal(lastV.tilt, 0);

  const customV = C.resolveInitialMapView(
    { mapStartupMode: 'custom', customMapStart: { lat: 18.7883, lng: 98.9853, zoom: 13 } },
    {},
    { lat: 7.9383, lng: 98.3094, zoom: 15 }
  );
  assert.equal(customV.source, 'custom');
  assert.equal(customV.lat, 18.7883);
  assert.equal(customV.zoom, 13);

  const bkkV = C.resolveInitialMapView(
    { mapStartupMode: 'default_bangkok' },
    {},
    { lat: 7.9383, lng: 98.9853, zoom: 15 }
  );
  assert.equal(bkkV.source, 'default_bangkok');
  assert.equal(bkkV.lat, C.DEFAULT_BANGKOK_CENTER.lat);
});

test('parseDirectLocationInput and parseTakeoutSavedPlaces parse coords, URLs, GeoJSON, CSV, and KML', () => {
  const c = C.parseDirectLocationInput('7.938394, 98.309400');
  assert.equal(c.kind, 'coords');
  assert.equal(c.lat, 7.938394);
  assert.equal(c.lng, 98.3094);

  const u = C.parseDirectLocationInput('https://www.google.com/maps/place/Phuket/@7.938394,98.309400,15z');
  assert.equal(u.kind, 'url');
  assert.equal(u.place, 'Phuket');
  assert.equal(u.lat, 7.938394);

  const q = C.parseDirectLocationInput('Café Amazon ป่าสัก');
  assert.equal(q.kind, 'query');
  assert.equal(q.place, 'Café Amazon ป่าสัก');

  const geo = JSON.stringify({
    type: 'FeatureCollection',
    features: [{
      type: 'Feature',
      geometry: { type: 'Point', coordinates: [98.3094, 7.9383] },
      properties: { title: 'ร้านกาแฟประจำ', note: 'เปิดเช้า', google_maps_url: 'https://www.google.com/maps?q=7.9383,98.3094' }
    }]
  });
  const parsedGeo = C.parseTakeoutSavedPlaces(geo, 'Saved Places.json', 'list-favorites');
  assert.equal(parsedGeo.length, 1);
  assert.equal(parsedGeo[0].name, 'ร้านกาแฟประจำ');
  assert.equal(parsedGeo[0].lat, 7.9383);
  assert.equal(parsedGeo[0].lng, 98.3094);

  const csv = 'Title,Note,URL\n"Spot A","Test note","https://www.google.com/maps?q=13.7462,100.5347"';
  const parsedCsv = C.parseTakeoutSavedPlaces(csv, 'list.csv', 'list-want');
  assert.equal(parsedCsv.length, 1);
  assert.equal(parsedCsv[0].name, 'Spot A');
  assert.equal(parsedCsv[0].listId, 'list-want');

  const kml = '<kml><Document><Placemark><name>KML Pin</name><description>Desc</description><Point><coordinates>100.5347,13.7462,0</coordinates></Point></Placemark></Document></kml>';
  const parsedKml = C.parseTakeoutSavedPlaces(kml, 'mymap.kml', 'list-pkit');
  assert.equal(parsedKml.length, 1);
  assert.equal(parsedKml[0].name, 'KML Pin');
  assert.equal(parsedKml[0].lat, 13.7462);
});

test('evaluatePasswordPolicy and validatePasswordReset enforce configured password rules', () => {
  const policy = { enabled: true, minLength: 10, minUpper: 1, minLower: 1, minDigits: 2, minSymbols: 1 };
  const weak = C.evaluatePasswordPolicy('abc1', policy);
  assert.equal(weak.ok, false);
  assert.ok(weak.missingKeys.includes('minLength'));
  assert.ok(weak.missingKeys.includes('minUpper'));
  assert.ok(weak.missingKeys.includes('minDigits'));
  assert.ok(weak.missingKeys.includes('minSymbols'));

  const strong = C.evaluatePasswordPolicy('Abcdef12!@', policy);
  assert.equal(strong.ok, true);
  assert.equal(strong.missingKeys.length, 0);

  const badReset = C.validatePasswordReset({ targetUsername: 'alice', confirmUsername: 'alice', newPassword: 'weak', confirmPassword: 'weak' }, policy);
  assert.equal(badReset.ok, false);
  assert.equal(badReset.reason, 'policy_failed');

  const goodReset = C.validatePasswordReset({ targetUsername: 'alice', confirmUsername: 'alice', newPassword: 'Strong12!@', confirmPassword: 'Strong12!@' }, policy);
  assert.equal(goodReset.ok, true);
});

test('RBAC role groups enforce admin, general, viewer, custom groups, and disabled users', async () => {
  const custom = [
    {
      id: 'accountant',
      nameTh: 'บัญชี',
      nameEn: 'Accountant',
      color: '#0D9488',
      tabs: ['transactions', 'analytics', 'export'],
      perms: { createTx: true, editTx: false, deleteTx: false, exportData: true, manageUsers: false, changeOwnPassword: false }
    }
  ];
  const groups = C.normalizeRoleGroups(custom);
  assert.ok(groups.some((g: any) => g.id === 'admin'));
  assert.ok(groups.some((g: any) => g.id === 'general'));
  assert.ok(groups.some((g: any) => g.id === 'viewer'));
  assert.ok(groups.some((g: any) => g.id === 'accountant'));

  const generalUser = { id: 'u1', username: 'gen', role: 'general', disabled: false };
  assert.equal(C.userHasPermission(generalUser, 'createTx', groups), true);
  assert.equal(C.userHasPermission(generalUser, 'deleteTx', groups), true);
  assert.equal(C.userHasPermission(generalUser, 'manageUsers', groups), false);
  assert.equal(C.userHasPermission(generalUser, 'changeOwnPassword', groups), false);

  const viewerUser = { id: 'u2', username: 'view', role: 'viewer', disabled: false };
  assert.equal(C.userHasPermission(viewerUser, 'createTx', groups), false);
  assert.equal(C.userHasPermission(viewerUser, 'editTx', groups), false);
  assert.equal(C.userHasPermission(viewerUser, 'deleteTx', groups), false);
  assert.equal(C.userHasPermission(viewerUser, 'manageUsers', groups), false);
  assert.equal(C.userHasPermission(viewerUser, 'changeOwnPassword', groups), false);

  const accUser = { id: 'u3', username: 'acc', role: 'accountant', disabled: false };
  assert.equal(C.userCanAccessTab(accUser, 'export', groups), true);
  assert.equal(C.userCanAccessTab(accUser, 'users', groups), false);
  assert.equal(C.userHasPermission(accUser, 'exportData', groups), true);
  assert.equal(C.userHasPermission(accUser, 'editTx', groups), false);

  const disabledHash = await C.hashPassword('Pass1234!');
  const loginRes = await C.diagnoseLogin([{ id: 'u4', username: 'off', role: 'general', disabled: true, salt: disabledHash.salt, passwordHash: disabledHash.hash }], 'off', 'Pass1234!');
  assert.equal(loginRes.ok, false);
  assert.equal(loginRes.reason, 'account_disabled');

  // Legacy per-user canViewAttachments must NOT override RBAC group permissions
  const viewerWithLegacyFlag = { id: 'u5', username: 'v2', role: 'viewer', canViewAttachments: true };
  assert.equal(C.userHasPermission(viewerWithLegacyFlag, 'viewAttachments', groups), false);
  const viewerWithOverride = { id: 'u6', username: 'v3', role: 'viewer', permOverrides: { viewAttachments: true } };
  assert.equal(C.userHasPermission(viewerWithOverride, 'viewAttachments', groups), true);
});

test('parseDeviceInfo, formatCumulativeDuration, and login history tracking work accurately', () => {
  const win = C.parseDeviceInfo('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36', 'th');
  assert.equal(win.deviceType, 'คอมพิวเตอร์');
  assert.equal(win.os, 'Windows');
  assert.equal(win.browser, 'Chrome');

  const ios = C.parseDeviceInfo('Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1', 'th');
  assert.equal(ios.deviceType, 'สมาร์ทโฟน');
  assert.equal(ios.os, 'iOS');
  assert.equal(ios.browser, 'Safari');

  const durTh = C.formatCumulativeDuration(365 * 86400 + 2 * 7 * 86400 + 3 * 86400 + 4 * 3600 + 5 * 60 + 6, 'th');
  assert.equal(durTh, '1 ปี 2 สัปดาห์ 3 วัน 4 ชม. 5 นาที 6 วินาที');

  const user: any = { id: 'u1', username: 'bob', loginCount: 0, totalLoginSeconds: 0, loginHistory: [] };
  const rec = C.appendUserLoginRecord(user, { sessionId: 's1', loginAt: '2027-01-01T00:00:00.000Z', ip: '1.2.3.4', deviceLabel: win.deviceLabel });
  assert.equal(user.loginCount, 1);
  assert.equal(rec.id, 's1');
  C.closeUserLoginRecord(user, 's1', '2027-01-01T00:02:00.000Z', 120);
  assert.equal(user.totalLoginSeconds, 120);
  C.closeUserLoginRecord(user, 's1', '2027-01-01T00:05:00.000Z', 300);
  assert.equal(user.totalLoginSeconds, 300); // delta-only, never double-counted

  const recExplicit = C.appendUserLoginRecord(user, { id: 'lh-99', sessionId: 'dev-1', loginAt: '2027-01-02T00:00:00.000Z', ip: '', deviceLabel: ios.deviceLabel });
  assert.equal(recExplicit.id, 'lh-99');
  assert.equal(recExplicit.sessionId, 'dev-1');
  C.closeUserLoginRecord(user, 'lh-99', '2027-01-02T00:01:00.000Z', 60);
  assert.equal(user.totalLoginSeconds, 360);
});

test('user-action verification planner, self-edit block, general-user block, and last-admin protection work accurately', () => {
  const groups = C.normalizeRoleGroups([
    {
      id: 'hr_manager',
      nameTh: 'ผู้จัดการบัญชี',
      nameEn: 'HR Manager',
      color: '#0D9488',
      tabs: ['transactions', 'users'],
      perms: { manageUsers: true }
    }
  ]);

  const adminA = { id: 'u1', username: 'userA', role: 'admin', disabled: false, twoFactor: { enabled: false, secret: '' } };
  const adminA2fa = { ...adminA, twoFactor: { enabled: true, secret: 'JBSWY3DPEHPK3PXP' } };
  const generalB = { id: 'u2', username: 'userB', role: 'general', disabled: false, twoFactor: null };
  const toppAdmin = { id: 'u3', username: 'topp.pyy', role: 'admin', disabled: false, twoFactor: null };
  const toppAdmin2fa = { ...toppAdmin, twoFactor: { enabled: true, secret: 'KRSXG5CTMVRXEZLU' } };
  const disabledAdmin = { id: 'u4', username: 'oldAdmin', role: 'admin', disabled: true, twoFactor: null };
  const hrMgr = { id: 'u5', username: 'hrmgr', role: 'hr_manager', disabled: false, twoFactor: null };

  // Step planner: all 4 combinations of Actor 2FA / Target 2FA
  assert.deepEqual(
    Array.from(C.buildUserActionVerificationSteps(adminA, toppAdmin)).map((s: any) => s.kind),
    ['actor_password']
  );
  assert.deepEqual(
    Array.from(C.buildUserActionVerificationSteps(adminA2fa, toppAdmin)).map((s: any) => s.kind),
    ['actor_password', 'actor_2fa']
  );
  assert.deepEqual(
    Array.from(C.buildUserActionVerificationSteps(adminA, toppAdmin2fa)).map((s: any) => s.kind),
    ['actor_password', 'target_2fa']
  );
  assert.deepEqual(
    Array.from(C.buildUserActionVerificationSteps(adminA2fa, toppAdmin2fa)).map((s: any) => s.kind),
    ['actor_password', 'actor_2fa', 'target_2fa']
  );
  // Symmetric: topp.pyy -> userA
  assert.deepEqual(
    Array.from(C.buildUserActionVerificationSteps(toppAdmin2fa, adminA)).map((s: any) => s.kind),
    ['actor_password', 'actor_2fa']
  );

  // Two active admins (disabled admin does NOT count)
  const twoAdminsList = [adminA, generalB, toppAdmin, disabledAdmin, hrMgr];
  assert.equal(C.countActiveAdmins(twoAdminsList), 2);
  assert.equal(C.isActiveAdminUser(disabledAdmin), false);
  assert.equal(C.isActiveAdminUser(adminA), true);

  // Rule 1 & 2: Admin A and topp.pyy CAN delete/edit/disable/demote each other when 2 active admins exist
  assert.equal(C.canActorModifyTargetUser(adminA, toppAdmin, twoAdminsList, groups, { action: 'delete' }).ok, true);
  assert.equal(C.canActorModifyTargetUser(adminA, toppAdmin, twoAdminsList, groups, { action: 'disable' }).ok, true);
  assert.equal(C.canActorModifyTargetUser(adminA, toppAdmin, twoAdminsList, groups, { action: 'edit', nextRole: 'general' }).ok, true);
  assert.equal(C.canActorModifyTargetUser(toppAdmin, adminA, twoAdminsList, groups, { action: 'delete' }).ok, true);

  // Rule 3: General user B CANNOT modify anyone
  assert.deepEqual({ ...C.canActorModifyTargetUser(generalB, adminA, twoAdminsList, groups, { action: 'edit' }) }, { ok: false, reason: 'no_permission' });
  assert.deepEqual({ ...C.canActorModifyTargetUser(generalB, toppAdmin, twoAdminsList, groups, { action: 'delete' }) }, { ok: false, reason: 'no_permission' });

  // Rule 4: NO account can edit/delete/disable/timeout itself (even Admin)
  assert.deepEqual({ ...C.canActorModifyTargetUser(adminA, adminA, twoAdminsList, groups, { action: 'edit' }) }, { ok: false, reason: 'cannot_modify_self' });
  assert.deepEqual({ ...C.canActorModifyTargetUser(adminA, adminA, twoAdminsList, groups, { action: 'delete' }) }, { ok: false, reason: 'cannot_modify_self' });
  assert.deepEqual({ ...C.canActorModifyTargetUser(adminA, adminA, twoAdminsList, groups, { action: 'disable' }) }, { ok: false, reason: 'cannot_modify_self' });
  assert.deepEqual({ ...C.canActorModifyTargetUser(adminA, adminA, twoAdminsList, groups, { action: 'timeout' }) }, { ok: false, reason: 'cannot_modify_self' });

  // Rule 5: Sole remaining active admin CANNOT be deleted, disabled, or demoted (even by custom manageUsers group)
  const oneAdminList = [adminA, generalB, disabledAdmin, hrMgr];
  assert.equal(C.countActiveAdmins(oneAdminList), 1);
  assert.deepEqual({ ...C.canActorModifyTargetUser(hrMgr, adminA, oneAdminList, groups, { action: 'delete' }) }, { ok: false, reason: 'last_admin' });
  assert.deepEqual({ ...C.canActorModifyTargetUser(hrMgr, adminA, oneAdminList, groups, { action: 'disable' }) }, { ok: false, reason: 'last_admin' });
  assert.deepEqual({ ...C.canActorModifyTargetUser(hrMgr, adminA, oneAdminList, groups, { action: 'edit', nextRole: 'general' }) }, { ok: false, reason: 'last_admin' });
  // Editing non-role metadata while keeping role === 'admin' IS allowed for another authorized account
  assert.equal(C.canActorModifyTargetUser(hrMgr, adminA, oneAdminList, groups, { action: 'edit', nextRole: 'admin' }).ok, true);
  // Deleting a disabled admin is allowed when 1 active admin still exists
  assert.equal(C.canActorModifyTargetUser(hrMgr, disabledAdmin, oneAdminList, groups, { action: 'delete' }).ok, true);
});


