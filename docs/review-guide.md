# Review by people

Two reviews cannot be done by software and have not been done: a lawyer reading the legal content, and a person who uses a screen reader going through the interface. This guide makes each one quick to run and gives the result somewhere to live.

## A. Legal content: counsel review

**Who:** a lawyer with Indian IT-law and data-protection experience, or your organisation's own counsel. **Time:** 2 to 4 hours for the whole pack; the items marked *Verify* matter most.

1. In Aegis open **Legal advisor, Counsel review** (or `/legal/review`). Press **Download review pack**. It is a spreadsheet with every law, rule, penalty and question-and-answer, its source, and the drafter's doubts. There are empty columns for the verdict and comments. Give it to the reviewer, with this note:
   - The text was drafted from public summaries and has never been checked against the Gazette.
   - Please check each statement of law, section number, deadline, penalty and commencement date. Items flagged *Verify* are the ones the drafter was least sure about.
   - Things already known to be uncertain: the DPDP Rules 2025 commencement dates; which medical-council regulations are in force for record retention; the numbering of the CERT-In Directions of 28 April 2022 (corrected on 2026-11-03: NTP is (i), 6-hour reporting is (ii), contact (iii), logs (iv)); Aadhaar storage by private entities; the BNS section numbers.
   - Please also say if anything important is **missing** for a college, a clinic or a retailer in India.
2. When the spreadsheet comes back, an administrator opens the Counsel review page, selects the items the reviewer went through, enters the reviewer's name and credentials (for example "Adv. A. Rao, Bar Council no. ...") and records **Approved**, **Changes needed** (with the comment) or **Not applicable**.
3. For *Changes needed*, edit `backend/app/legal_data.json`. The approval for any item whose text changed automatically shows as **Changed since review**, so a lawyer's sign-off is never silently attached to different words. Send the changed items back.
4. The Legal advisor page and the PDF report then say how many items were reviewed and by whom, instead of "not yet reviewed".

What the record is not: Aegis cannot check who the reviewer is or whether they are qualified. It stores the name an administrator typed. If you need proof, keep the signed spreadsheet or the lawyer's e-mail alongside.

## B. Screen reader pass

**Who:** a person who uses a screen reader daily is far better than a sighted person trying one. **Time:** about 90 minutes.
**Combinations worth covering:** NVDA with Firefox or Edge on Windows (free), VoiceOver with Safari on a Mac or iPhone, and TalkBack with Chrome on Android if your users use phones.

Automated checks (axe) already pass on every page, but they find only part of the problems. Try these tasks without looking at the screen:

| # | Task | What good looks like |
|---|---|---|
| 1 | Sign in with username, password and the 6-digit code | Each field is announced with its label; an error is announced when it appears, without moving focus away |
| 2 | Find the main navigation and move between sections | Landmarks are announced (navigation, main); links say where they go |
| 3 | On the Overview, read the four headline figures | Each figure is read with its meaning ("Security posture 62 of 100"), not as bare numbers |
| 4 | Open Controls and assessment, rate a control 0 to 4 | The rating group is announced as a group with the selected value; changing it is confirmed |
| 5 | Attach a file as evidence | The file picker button is labelled; success or failure is announced |
| 6 | Open an incident, tick a checklist step | The step's state (checked or not) is announced when it changes |
| 7 | Read the CERT-In countdown | The remaining time is available as text and the "overdue" state is not conveyed by colour alone |
| 8 | Use the risk heatmap | Each cell says its likelihood, impact, score and number of risks |
| 9 | Open and close a dialog (Add vendor) and a side panel (History) | Focus moves into it, stays inside, and returns to the button on close; Escape closes |
| 10 | Delete a task and undo it | The toast is announced; the Undo button can be reached with the keyboard in time |
| 11 | Use a data table: sort, search, open a row | Column headers announce sort state; rows can be opened with the keyboard |
| 12 | Open Settings, Backup and restore and read the restore warning | The warning is read before the confirm field; the disabled button says why |
| 13 | Switch the theme, text size and high-contrast mode | The control states are announced; nothing disappears at larger text |

For each task note: pass, partly, or fail, what the screen reader said, and the page. File each problem as an issue with the browser and screen reader versions.

## Results

| Review | Date | Reviewer | Outcome | Where recorded |
|---|---|---|---|---|
| Counsel review of legal content | not yet done | | | |
| Screen reader: NVDA + Firefox/Edge | not yet done | | | |
| Screen reader: VoiceOver + Safari | not yet done | | | |
| Screen reader: TalkBack + Chrome | not yet done | | | |
