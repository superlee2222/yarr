# Security Specification — 야르 방명록 (Public Guestbook)

## 1. Data Invariants
1. Every document in `/guestbook/{entryId}` contains **only** the keys `name`, `message`, and `createdAt`.
2. `entryId` is a valid alphanumeric/underscore/hyphen string with length between 1 and 128 characters.
3. `name` is a non-blank string with length `1..20`.
4. `message` is a non-blank string with length `1..120`.
5. `createdAt` is strictly a Firestore server `timestamp` equal to `request.time`.
6. Entries are append-only/immutable from the client (`update` and `delete` are denied).
7. Collection `list` queries must be bounded (`limit <= 100`) to mitigate unbounded read scraping.
8. All other collections and document paths are denied by default.

## 2. Adversarial Payloads ("Dirty Dozen")
1. **Shadow field injection**: `{ name: "민수", message: "안녕", createdAt: serverTime, isAdmin: true }` → DENIED (`hasOnly`).
2. **Missing required field (`message`)**: `{ name: "민수", createdAt: serverTime }` → DENIED (`hasAll`).
3. **Missing required field (`createdAt`)**: `{ name: "민수", message: "안녕" }` → DENIED (`hasAll`).
4. **Spoofed timestamp (past/future)**: `{ name: "민수", message: "안녕", createdAt: new Date("2020-01-01") }` → DENIED (`createdAt == request.time`).
5. **Type confusion (`name` as number)**: `{ name: 123, message: "안녕", createdAt: serverTime }` → DENIED (`name is string`).
6. **Type confusion (`message` as array/object)**: `{ name: "민수", message: ["안녕"], createdAt: serverTime }` → DENIED (`message is string`).
7. **Whitespace-only `name`**: `{ name: "   ", message: "안녕", createdAt: serverTime }` → DENIED (`name.trim().size() >= 1`).
8. **Whitespace-only `message`**: `{ name: "민수", message: "   ", createdAt: serverTime }` → DENIED (`message.trim().size() >= 1`).
9. **Oversized `name` (21+ chars)**: `{ name: "가".repeat(21), message: "안녕", createdAt: serverTime }` → DENIED (`name.size() <= 20`).
10. **Oversized `message` (121+ chars / DoS payload)**: `{ name: "민수", message: "가".repeat(121), createdAt: serverTime }` → DENIED (`message.size() <= 120`).
11. **Unauthorized mutation/deletion**: `updateDoc` or `deleteDoc` on `/guestbook/{entryId}` → DENIED (`allow update, delete: if false`).
12. **Unbounded collection dump / arbitrary collection write**: `getDocs(collection(db, "guestbook"))` without `limit <= 100`, or `setDoc(doc(db, "admins", "x"), {})` → DENIED (bounded list guard & default-deny catch-all).

## 3. Red Team Audit Summary
- **Identity Spoofing**: N/A (public no-login guestbook by explicit user request; no privileged roles or ownership fields exist).
- **State Shortcutting / Tampering**: Closed — `update` and `delete` are completely blocked (`if false`).
- **Resource Poisoning / Shadow Update**: Closed — `isValidId()` guards document IDs, `hasAll`/`hasOnly` blocks ghost fields, and strict `.size()` bounds block oversized payloads.
- **Temporal Integrity**: Closed — `createdAt == request.time` prevents backdating/future-dating entries.
- **Unbounded Scraping**: Mitigated — `allow list` requires `request.query.limit != null && request.query.limit <= 100`.
- **PII Exposure**: None — no email, phone, address, or account identifiers are stored.
