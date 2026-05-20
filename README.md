# SecureAuth Working Prototype

This prototype demonstrates the teacher's requested partial but functional implementation:

- User interaction: login, registration, dashboard navigation, profile/security updates, audit filtering, logout, and denied-access simulation.
- API communication: the frontend calls `/api/login`, `/api/register`, `/api/me`, `/api/profile`, `/api/audit-logs`, and `/api/logout`.
- Data storage/retrieval: the Node server persists users, sessions, and audit logs in `data/db.json`.
- Three interacting modules: Auth creates sessions, Profile retrieves/updates user security settings, and Audit records/retrieves events from both modules.

Default demo account:

- Username: `alex`
- Password: `Secure123!`

Run with:

```bash
node server.js
```

Then open:

```text
http://localhost:4173
```

## New Security Features

- Password validation
- Session management
- Audit logging
- Protected authentication routes

## Future Improvements

- Two-factor authentication
- Database encryption
- JWT authentication
