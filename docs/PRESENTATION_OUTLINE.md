# Presentation deck — slide-by-slide script

**Purpose:** the deck you screen-share in a technical interview when they ask you to walk through a project. Also works as a standalone PDF you attach to job applications.

**Length:** 8 slides. Aim for ~90 seconds per slide when presenting = a ~12-minute talk.

**Design rules to keep it professional:**
- One idea per slide. If you're tempted to add a second, make it a second slide.
- Every code block gets *at most* 10 lines. If it's longer, screenshot only the relevant fragment.
- Dark background, high contrast. Screenshots on white cards.
- Use the same three accent colors throughout. Suggestion: teal (primary), amber (highlights), red (only for CRITICAL/severity).

---

## Slide 1 — Title

**Text on slide:**
- Sentinel Pipeline
- A mini-SIEM for practicing SOC workflows
- Michaud Moise · github.com/moise97/sentinel-pipeline
- QR code linking to the repo (bottom right)

**What you say:**
> "I built Sentinel Pipeline to practice the daily work of a SOC analyst end-to-end — ingest logs, detect attacks, enrich with real threat intel, and serve it through an API. I'll walk through the architecture, three design decisions I'd defend in code review, and demo it live."

---

## Slide 2 — The problem

**Text on slide:**
- 1 Linux server = 1000s of auth log lines/day
- Somewhere in there: brute force, botnet, or compromise
- Humans can't read every line
- Real SOCs use SIEMs (Splunk, Elastic) to solve this
- **This is my honest, end-to-end version**

**What you say:**
> "The problem is signal-in-noise. One server produces thousands of authentication log lines a day, and somewhere in there is usually an attacker. A human can't read every line. Real security operations centers use SIEMs — Splunk, Elastic. I built an honest small version of one so I could learn every layer."

---

## Slide 3 — Architecture

**Text on slide:** the ASCII pipeline diagram from the README, blown up.

**What you say:**
> "Six stages. Raw logs get parsed into structured events with regex. Events get stored in SQLite. Detection rules scan events and write incidents. Incidents get enriched against AbuseIPDB. Everything's served through a FastAPI layer and read by a Streamlit dashboard. Each stage is one Python file — separation of concerns you can read in a coffee break."

---

## Slide 4 — Detection engine

**Text on slide:** the three rules table from the README:

| Rule | MITRE | Severity | Logic |
|------|-------|----------|-------|
| ssh_brute_force | T1110.001 | High | ≥5 fails / IP / 10 min |
| username_enumeration | T1110.003 | Medium | ≥4 invalid users / IP |
| success_after_failures | T1078 | Critical | Fails, then success |

Plus a screenshot of a real `analyze` output showing 3 incidents.

**What you say:**
> "Three rules, each a plain Python function, each mapped to MITRE ATT&CK — that's the vocabulary interviewers listen for. The critical one is the interesting one: an IP fails a bunch of times then succeeds. In a real SOC that's the alert that gets the analyst out of their chair."

---

## Slide 5 — Threat-intel enrichment

**Text on slide:**
- Live query → AbuseIPDB (community reputation database)
- Screenshot of the `lookup` output showing score 100/100 for a real IP
- The enrichment decision ladder:
  1. Private IP? → skip
  2. Fresh cache? → return cached
  3. API key set? → call API
  4. API down? → graceful degrade

**What you say:**
> "Detection is only half. When my rules flag an IP, I want to know who I'm dealing with. So I integrated AbuseIPDB — a community threat-intel database. Here's a real lookup: score 100 out of 100, hundreds of community reports, active today. The four-step ladder is the professional part: private IPs never leak, results cache for 24 hours, API keys live in environment variables, and if the API's down the whole pipeline degrades gracefully."

---

## Slide 6 — Service layer + tests

**Text on slide:**
- Screenshot of the Swagger UI page
- List of endpoints: /health, /incidents, /incidents/{id}, /top-attackers, /stats, /ip/{ip}/reputation
- "21 tests · dependency injection · isolated temp DBs · CI on every push"
- Green CI badge

**What you say:**
> "I wrapped everything in a FastAPI service. Read-only by design — ingestion stays in the CLI, so a bug in the API can never corrupt evidence. Six endpoints, auto-generated Swagger docs, all covered by a 21-test pytest suite using dependency injection so tests never touch real data. GitHub Actions runs those 21 tests on every push, on two Python versions."

---

## Slide 7 — Dashboard + drill mode

**Text on slide:**
- Screenshot of the Streamlit dashboard (the KPI tiles + severity chart + incident queue)
- Screenshot of a drill mode debrief output

**What you say:**
> "The dashboard consumes the API, not the database — so the storage layer could be swapped without changing the UI. Plus a drill mode I built for daily practice: eight scenario logs, randomly dealt, graded with a debrief. Two of them are deliberately designed to slip past my current detection rules — a slow brute force spread over hours, and a distributed botnet attack from multiple IPs. That's where the honest roadmap lives."

---

## Slide 8 — Roadmap + closer

**Text on slide:**
- The 5 open issues from the README
- "Design decisions I'd defend: write/read isolation · cache-first enrichment · documented blind spots · two-table schema · DI for tests"
- Contact / repo QR code

**What you say:**
> "Here's what I haven't built yet, written up as GitHub issues. I'd rather show the roadmap than pretend it's finished — a slow-brute-force detector, a distributed-attack detector, pagination, API auth, a second intel source for cross-verification. Happy to go deeper on any layer, or run the live demo now."

---

## Notes for making the actual PowerPoint

- **Use PowerPoint or Google Slides**, not Keynote — recruiters open .pptx directly.
- **Export a PDF version too** — email attachments render better as PDF.
- **Do not read the slides verbatim.** The bullets are anchors; the story is what you say.
- **Practice on video once.** Record yourself doing it in 12 minutes. You'll spot every stumble.
- **Screenshot everything at retina resolution** — pixelated screenshots look amateur.
- **Put the QR code on slides 1 and 8** — that's where they'll want to reach for the repo.
