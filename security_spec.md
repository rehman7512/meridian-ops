# Security Specification — ZEcoda-traders

## 1. Data Invariants

1. **Single Authorized CEO**: Only `arehman032003@gmail.com` with `request.auth.token.email_verified == true` can claim the `/admins/{uid}` document or hold CEO privileges.
2. **No Self-Registration for Employees**: Only an authenticated CEO can create, deactivate, or delete `/employees/{uid}` records.
3. **Immutable Role & Identity Fields**: `role`, `uid`, `email`, `employeeId`, `createdBy`, and `createdAt` cannot be modified by an employee.
4. **PII Isolation**: Employees can only read their own `/employees/{uid}` record. Employees cannot `list` the `/employees` collection or `get` another employee's document.
5. **Deactivated Employee Lockout**: An employee with `status == 'inactive'` immediately loses read/write access to tasks, products, documents, and profile updates.
6. **Task Ownership & Terminal State Lock**: Employees can only read and submit updates to tasks where `assigneeId == request.auth.uid`. Employees cannot set `status` to `approved` or `rejected`, cannot edit `ceoFeedback`, and cannot modify a task once `status == 'approved'`.
7. **Scoped Shared Visibility**: Employees can only read products and documents where `visibility == 'all'` or their `uid` is included in `sharedWithIds`.
8. **Strict Timestamp & Boundary Enforcement**: All `createdAt`/`updatedAt` timestamps must match `request.time`, all IDs must match `^[a-zA-Z0-9_\-]+$`, and all strings/arrays have explicit max sizes.

## 2. Adversarial "Dirty Dozen" Payloads

1. **Spoofed CEO Claim**: Unverified email matching CEO email attempts `create /admins/attacker`. Expected: `PERMISSION_DENIED`.
2. **Non-CEO Admin Creation**: Verified unrelated email attempts `create /admins/other`. Expected: `PERMISSION_DENIED`.
3. **Employee Self-Registration**: Authenticated user without CEO role attempts `create /employees/self`. Expected: `PERMISSION_DENIED`.
4. **Role Escalation Update**: Active employee updates `/employees/{self}` with `{ role: 'ceo' }`. Expected: `PERMISSION_DENIED`.
5. **Shadow Ghost Field**: Active employee updates `/employees/{self}` with `{ contactNumber: '555', isVerified: true }`. Expected: `PERMISSION_DENIED`.
6. **Cross-Employee PII Read**: Employee A attempts `get /employees/{employeeB}`. Expected: `PERMISSION_DENIED`.
7. **Employee Roster Scrape**: Employee A attempts `list /employees`. Expected: `PERMISSION_DENIED`.
8. **Task Self-Approval**: Assigned employee updates `/tasks/{taskId}` with `{ status: 'approved' }`. Expected: `PERMISSION_DENIED`.
9. **Post-Approval Tampering**: Assigned employee updates an already `approved` task submission report. Expected: `PERMISSION_DENIED`.
10. **Other Employee Task Read**: Employee A attempts `get /tasks/{taskAssignedToB}`. Expected: `PERMISSION_DENIED`.
11. **Deactivated Access**: Inactive employee attempts `update /tasks/{taskId}` or `list /documents`. Expected: `PERMISSION_DENIED`.
12. **ID Poisoning & Oversized Payload**: Request writes doc ID with spaces/symbols or a 5,000-character string into `title`. Expected: `PERMISSION_DENIED`.
