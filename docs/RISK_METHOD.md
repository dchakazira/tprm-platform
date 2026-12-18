# How the risk score works

All the rules are in [`tprm/scoring.py`](../tprm/scoring.py). This page explains why they are there.

## The formula

```text
before   = (criticality + data sensitivity - 1) x 20        where Low = 1, Medium = 2, High = 3
credit   = 0.5 x maturity / 100                             0 if there are no valid answers
domain   = min(100, 30 + 10 x (malicious + suspicious / 2)) 0 if there are no detections
risk now = the larger of  before x (1 - credit)  and  domain
```

| Level | Score | What to do |
|---|---|---|
| Low | 0 to 20 | Routine review |
| Medium | 21 to 50 | Follow up the listed gaps |
| High | 51 to 80 | Agree a plan and dates |
| Critical | 81 to 100 | Management decides whether to continue, limit data or leave |

## Worked examples

These are the sample vendors, so you can check them in the app.

| Vendor | Before | Maturity | After credit | Domain | Risk now |
|---|---:|---:|---:|---:|---|
| Tollgrove Payments | 100 | 100 | 50 | 0 | **50 Medium** |
| Saltbrae Checkout | 100 | 53 | 74 | 85 | **85 Critical** |
| Brackwater Cloud Backup | 100 | none yet | 100 | not checked | **100 Critical** |
| Oakrill IT Support | 80 | 35 | 66 | 0 | **66 High** |
| Dunmarsh File Sharing | 20 | 60 | 14 | 65 | **65 High** |
| Fennimoor Marketing | 60 | out of date | 60 | 35 | **60 High** |

## Why these rules

**Controls can remove only half of the risk.** Vendors mark their own answers. If a perfect form could take a critical vendor to Low, the easiest way to look safe would be to tick every box.

**No answers earn no credit.** An unassessed vendor scores the same as one with no controls. The first version treated missing answers as if nothing were wrong.

**Answers expire after 12 months.** Security changes, and old answers are weak evidence.

**Detections set a minimum instead of being averaged in.** An average lets good paperwork hide a domain that security engines are flagging today.

**One detection is only Medium.** A single engine is often wrong. Agreement between engines is what matters, so the score grows with each one.

**A clean domain lowers nothing.** It shows only that nobody has flagged the domain.

**A failed check changes nothing.** If VirusTotal is down, the last real result stays, and the failure is shown.

## Questions and NIST CSF 2.0

| Question | Points | Related items |
|---|---:|---|
| Independent assurance | 15 | ID.RA-10: assess critical suppliers before buying |
| Encryption | 20 | PR.DS-01, PR.DS-02: protect stored and sent data |
| Recent breaches | 15 | GV.SC-07: understand and monitor supplier risk |
| Access control | 20 | PR.AA-03, PR.AA-05: authentication and least privilege |
| Incident response | 15 | GV.SC-08, ID.IM-02: include suppliers in planning and tests |
| Backup and recovery | 15 | PR.DS-11: keep and test backups |

The app itself supports GV.SC-04 (know suppliers and rank them by criticality), GV.SC-06 (check before signing), GV.SC-07 (monitor over time) and DE.CM-06 (monitor external providers).

This shows which parts of the framework each question relates to. It is not a claim of compliance. Source: [NIST CSWP 29](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf).

## Known weaknesses

- The points, the 50% limit and the level boundaries are judgements. They have not been tested against real incidents.
- The score is a ranking aid. A vendor at 80 is not "twice as risky" as one at 40.
- Every question can be answered dishonestly. A real program would ask for evidence for critical vendors.
- VirusTotal sees the public domain only. It says nothing about the vendor's internal security.
- A vendor rated Low and Low stays Low even with no controls. That is deliberate, but it depends on the ratings being right.
