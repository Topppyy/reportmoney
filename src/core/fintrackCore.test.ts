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

