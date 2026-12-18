# Threat model

Scope: one organization, a handful of staff users, and vendors who receive a questionnaire link.

## What needs protecting

- Vendors' answers, which describe their security weaknesses
- Scores and the audit log, which people rely on to make decisions
- Staff accounts, questionnaire links and API keys

## Who can reach what

```text
Vendor (link only) ----> /q/<secret>      one form, one submission
Staff (signed in) -----> all other pages  viewer reads, analyst edits, admin deletes and audits
App -------------------> VirusTotal       sends the vendor's domain name only
App -------------------> SendGrid         sends the vendor's name, email address and the link
```

Everything a vendor types is treated as hostile, because it is later shown to a signed-in analyst.

## Threats and protections

| Threat | Protection | Guarded by |
|---|---|---|
| Vendor's answer runs code in the analyst's browser | Escaping in every template, and a content security policy without inline code | `test_vendor_text_is_shown_as_text_not_code` |
| Password guessing | 5 failures per account and address, or 20 per address, pause sign-in for 15 minutes | `test_repeated_wrong_passwords_are_blocked` |
| Finding valid usernames | Same message and similar work for unknown names | Design |
| Stolen session cookie | HttpOnly, SameSite and Secure flags, 8-hour limit, sign-out ends every copy | `test_sign_out_ends_a_copied_session` |
| Another site triggers an action | CSRF token on every POST, and no changes through GET | `test_every_action_rejects_a_missing_csrf_token` |
| Staff exceed their role | Server-side role check. A test walks every route, so a new one cannot be public by accident | `test_new_routes_cannot_be_public_by_accident` |
| Link is guessed, reused or found in a copied database | 256-bit random value, one use, 30 days, only the hash stored | `test_the_database_does_not_hold_the_link` |
| Link leaks to other sites | Referrer policy, and email click tracking turned off | `test_security_headers`, `test_email_contents` |
| Forged host name poisons emailed links | Links use the configured address, and other hosts are refused | `test_production_cookies_and_host_check` |
| Export runs a formula in a spreadsheet | Formula-like cells get a leading apostrophe | `test_export_cannot_run_formulas` |
| VirusTotal failure looks like a clean result | Failures are stored separately and never replace a result | `test_a_failed_lookup_never_looks_clean` |
| Vulnerable packages | Exact versions, checked with pip-audit on December 18, 2026 | Manual check |

## Not covered

| Gap | What a real deployment would need |
|---|---|
| Packages are checked by hand | An automatic check on every change |
| No multi-factor sign-in | Single sign-on with multi-factor |
| Passwords are not compared with leaked-password lists | A breached-password check |
| Guessing from many addresses is not fully stopped | Limits at the network edge |
| Anyone holding a link can answer it | Vendor sign-in, or confirming answers by phone for critical vendors |
| All staff see all vendors | Access per team |
| The audit log can be changed by anyone with database access | Copying logs to separate storage |
| The database is not encrypted by the app | Disk encryption and tested backups |
| HTTPS comes from a reverse proxy | Correct proxy setup, with `TPRM_PROXY_COUNT` matching it |
