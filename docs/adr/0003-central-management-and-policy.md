# ADR 0003: managing a machine and its settings from the CentralServer

- Status: accepted
- Date: 2026-12-09

## Context

A machine's settings are protected by its admin password
(`admin_password_hash`), which also guards "Stop the server" in the tray. In a
company this password is shared by the support team, never rotates, and leaves
no trace of who used it. The settings themselves live in each machine's file,
so one change for the whole fleet means visiting every machine.

The CentralServer already authenticates people against Active Directory. It
should also say **who may manage a machine** and **which settings a machine
must use**.

## Decision

1. **Managing is not accessing.** "May manage" is a separate list
   (`managers`: subject + machine or `*`), apart from the access grants. It
   never goes into a ticket and never gives access to the screen, so an older
   machine or client cannot mistake it for a permission.
2. **The central server decides, the machine asks.** With
   `central_manage = true`, OpenVNC Config (opening the settings, or `--stop`
   from the tray) signs in to the central server (username and password, or the
   Windows account through Kerberos) and calls `POST /api/manage` with
   `{"machine", "action": "settings" | "stop"}`. The central server checks the
   account again against AD, answers `{"allowed": true, "user", "display"}` or
   403, and audits every answer (`central_manage`). If there is also an admin
   password, either one opens the lock.
3. **Settings come from a closed list.** With `central_policy = true`, the
   machine reads `GET /api/policy` (machine credential) and lays the settings
   over its own file. Only the keys in `openvnc_security::policy::KEYS` can
   come from the central server: none of them runs a program, points to a
   path, changes a credential or changes how the machine reaches the central
   server. Values are checked by the central server before storing them and
   by the machine before applying them; a value outside the list is dropped.
4. **Never worse than the file alone.** The machine keeps the last settings
   received (`<state_dir>/central-policy.json`) and uses them when the central
   server cannot be reached. If the file plus the settings is not a valid
   configuration, the settings are ignored and the event logged.
5. **Applying a change.** The machine asks every minute. A change is saved and
   audited (`central_policy`). The Windows service helper restarts itself when
   no one is connected (the service relaunches it); any other process applies
   it at the next restart.
6. **Announced, never assumed.** The discovery document lists
   `"openvnc_features": ["manage", "policy"]`. OpenVNC Config only calls
   `/api/manage` when `manage` is listed, and tells the user to update an
   older central server otherwise. Both features are off by default on the
   machine.

## Compatibility (ADR 0001)

Nothing released changes: no ticket claim, message or field is touched. The
additions are two endpoints, one discovery field and two optional
configuration keys, all frozen by vector tests
(`frozen_manage_and_policy_documents` in `servers/central/src/api.rs`). The
lists `openvnc_features`, the `action` values and the policy keys are append
only; removing or renaming one is a new negotiated feature.

## Consequences

- A company can rotate nothing and still know who stopped or reconfigured a
  machine: the audit log has the AD account.
- A machine with `central_manage = true` and no network to the central server
  cannot be opened without its admin password; keep one as the emergency
  route.
- Settings outside the list (listen address, credentials, programs, paths)
  stay local on purpose.
