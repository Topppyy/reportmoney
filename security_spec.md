# FinTrack Cloud — Firestore Security Specification (Phase 0)

## 1. Data Invariants
1. **Strict Owner Isolation**: Every workspace `/workspaces/{ownerUid}` and all subcollections (`transactions`, `favorites`, `exportHistory`) belong strictly to the verified Firebase Auth user whose `uid == ownerUid` and `email_verified == true`.
2. **Master Gate**: Any read/write on a subcollection requires the parent workspace `/workspaces/{ownerUid}` to exist and belong to `request.auth.uid`.
3. **Immutable Ownership & Timestamps**: `ownerId` and `createdAt` can never change after creation. Both `createdAt` (on create) and `updatedAt` (on create/update) MUST equal `request.time`.
4. **No Shadow Fields**: Every `create` verifies `keys().hasAll(...) && keys().hasOnly(...)`; every `update` wraps with `isValid[Entity](incoming())` and checks `affectedKeys().hasOnly(...)`.
5. **No Binary Blobs / Resource Poisoning**: Every string has a strict `.size()` limit, every list has a `.size()` limit, and every document ID matches `^[a-zA-Z0-9_\-]+$` with length `<= 128`. Attachment binary images live exclusively in Google Drive.
6. **Verified Email Only**: All operations require `request.auth != null && request.auth.token.email_verified == true`.
7. **Default Deny**: Any unmatched path (including `/test/connection`) is denied.

## 2. "Dirty Dozen" Malicious Payloads (All MUST fail with PERMISSION_DENIED)
1. Unauthenticated read of `/workspaces/userA`.
2. Unverified-email user writing `/workspaces/userA`.
3. UserB reading `/workspaces/userA` or listing `/workspaces/userA/transactions`.
4. UserA creating `/workspaces/userA` with `ownerId: "userB"`.
5. UserA creating `/workspaces/userA` with shadow field `isAdmin: true`.
6. UserA creating `/workspaces/userA` with forged client `createdAt` (`!= request.time`).
7. UserA creating `/workspaces/userA/transactions/bad!id$with*spaces` (ID poisoning).
8. UserA creating `/workspaces/userA/transactions/tx1` when parent `/workspaces/userA` does not exist (orphaned write).
9. UserA updating `/workspaces/userA/transactions/tx1` changing `ownerId` or `createdAt` (immortality bypass).
10. UserA updating `/workspaces/userA/transactions/tx1` with `details` > 4000 chars or `amount` as a string (value poisoning).
11. UserA creating `/workspaces/userA/favorites/fav1` with negative `usageCount: -5` or > 1000000 chars title.
12. UserA listing `/workspaces/userA/exportHistory` with a query that doesn't match `resource.data.ownerId == request.auth.uid`, or writing to `/unknown/doc`.
