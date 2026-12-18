# Security review of the first version

In December 2026 I reviewed my April 2026 capstone with Claude, an AI tool, before calling it finished. Claude did most of the testing and wrote most of the fixes, under my direction. Its 14 tests all passed. It still had serious problems, because the tests only checked scoring and never acted like an attacker.

Each problem below was first reproduced by running the old code, then fixed, then covered by a test. Everything ran locally with invented data.

## Security problems

| # | Severity | What happened in the old version | Fix | Test |
|---|---|---|---|---|
| 1 | High | A vendor could put a script in an answer, and it ran in the analyst's browser | Pages moved to escaping templates, plus a strict content security policy | `test_vendor_text_is_shown_as_text_not_code` |
| 2 | High | Anyone could create an account and become an analyst with access to every vendor | Public sign-up removed | `test_there_is_no_public_sign_up` |
| 3 | Medium | 30 wrong passwords could be tried in a row with no delay or block | Failed sign-ins are limited | `test_repeated_wrong_passwords_are_blocked` |
| 4 | Medium | A questionnaire link never expired and could be used again to replace earlier answers | One use, 30 days, stored as a hash | `test_a_link_works_once` |
| 5 | Medium | Exported vendor names could run as spreadsheet formulas | Risky cells are made harmless | `test_export_cannot_run_formulas` |
| 6 | Low | Two actions had CSRF protection turned off, and a third ran from a plain link | Every change is a POST with a token | `test_every_action_rejects_a_missing_csrf_token` |
| 7 | Low | No security headers | Added to every response | `test_security_headers` |
| 8 | Low | A web page started the test suite on the server | Removed. Tests run from the command line | None needed |

Severity is my own judgement, based on what an attacker would gain in this app.

## Wrong answers

For a risk tool, a wrong score is as harmful as a security hole.

| # | What happened in the old version | Fix | Test |
|---|---|---|---|
| 9 | "We are **not** certified" earned full marks, because the code searched for the word "certified" | Vendors choose from defined answers. Notes never affect the score | `test_free_text_cannot_change_the_score` |
| 10 | "Yes, a k**no**wn breach" counted as no breach, because it contains "no" | Same fix | `test_free_text_cannot_change_the_score` |
| 11 | Good controls could never lower the risk. Perfect answers and no answers both scored 90 for a critical vendor | New formula, with the reasoning written down | `test_good_controls_lower_risk` |
| 12 | One detection scored the same as sixty | The score grows with agreement between engines | `test_threat_score_grows_with_detections` |
| 13 | Deleting a vendor that had a questionnaire crashed the app | Related records are removed together, and the audit log keeps the name | `test_deleting_a_vendor_with_history_works` |
| 14 | Once a vendor had an alert, later ones of the same type were never raised | An alert appears each time results get worse | `test_alerts_appear_when_things_get_worse_only` |

## Claims I corrected

- The summaries were called "AI-assisted". They were fixed rules, so the app now says so.
- The method page claimed NIST CSF 2.0 but used category codes from version 1.1. They now come from the 2.0 document.

## Lessons

1. **Passing tests show only what you thought to test.** The new suite includes attacks and wrong use, not just the happy path.
2. **Searching for words is not understanding them.** If an answer affects a decision, ask for it in a form that cannot be misread.
3. **"Unknown" needs its own state.** Treating missing data as safe was the most misleading error in the old scores.

This was a review of my own work, not an independent test. The [threat model](THREAT_MODEL.md) lists what is still open.
