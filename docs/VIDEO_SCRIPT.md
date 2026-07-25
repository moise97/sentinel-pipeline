# Walkthrough video — script + recording checklist

**Goal:** a 3–4 minute unlisted YouTube video linked at the top of the README. Recruiters click README video links; almost no one clicks GitHub repos cold. This is the single highest-leverage artifact in Phase 5.

**Length target:** 3:30. Anything longer and viewership drops sharply.

**Tools:** QuickTime (Mac, built-in) or OBS (free, more features). Screen record + mic input.

---

## Pre-flight checklist

Before you hit record, get everything ready so you can flow without fumbling:

- [ ] Terminal font ≥16pt (`Cmd + +` in Terminal app). Screen readers will see this on YouTube at 720p.
- [ ] Terminal window ~1280x720 (roughly half your MacBook screen). Full screen looks aggressive on YouTube.
- [ ] Venv activated, API key exported: `source .venv/bin/activate && export ABUSEIPDB_API_KEY='...'`
- [ ] Clean terminal: `cd ~/3-job-task-projects/sentinel-pipeline && clear`
- [ ] Fresh database: `rm -f sentinel.db`
- [ ] Browser tabs ready in order: Swagger docs (`http://127.0.0.1:8000/docs`), AbuseIPDB statistics page, GitHub repo
- [ ] API server pre-started in a *second* terminal (won't be on screen)
- [ ] Streamlit dashboard pre-started in a *third* terminal (won't be on screen)
- [ ] Quiet room, headphones off, phone silenced
- [ ] Water within reach, deep breath, roll

---

## The script

### [0:00–0:20] Intro — face to camera OR clean terminal on screen

> "Hey, I'm Michaud. This is Sentinel Pipeline — a mini-SIEM I built to practice SOC analyst workflows on realistic log data. It ingests logs, detects attacks, checks a live threat-intel database, generates SOC-style reports, and serves everything through a REST API and dashboard. Let me show you how it works."

### [0:20–1:00] Move 1 — Detection

*Screen: terminal*

Type:
```bash
python -m sentinel.main analyze sample_logs/auth.log
```

As output appears, narrate:

> "Every run starts with a raw Linux auth log. My parser turns each line into a structured event and drops it into SQLite. Three detection rules scan the events — brute force, username enumeration, and success-after-failures. The critical incident here is the important one: an IP failed twelve times against my account, then succeeded. In a real SOC that's the alert that gets escalated immediately."

### [1:00–1:50] Move 2 — Live threat intel

*Switch to browser: AbuseIPDB statistics page*

> "But detection is only half. When my rules flag an IP, I want to know *who* I'm dealing with. AbuseIPDB is a community threat-intel database — think of it as a shared bulletin board where security teams worldwide report attackers. Let me grab one from their most-reported list live."

Copy top IP → switch to terminal:
```bash
python -m sentinel.main lookup <IP>
```

> "Score 100 out of 100. Hundreds of community reports. Located in [wherever]. Active today. Now compare it to Google's DNS:"

```bash
python -m sentinel.main lookup 8.8.8.8
```

> "Score zero. Same code path, opposite verdict. And professionally — private IPs never get sent to the API, results cache for 24 hours in SQLite, the API key comes from an environment variable, and the pipeline degrades gracefully if the API's down."

### [1:50–2:30] Move 3 — The API and its docs

*Switch to browser: Swagger UI at localhost:8000/docs*

> "Everything I just showed is also served through a FastAPI service. This documentation page — Swagger UI — is auto-generated from my Python code; I didn't write a line of it. Six read-only endpoints. Let me hit top-attackers live."

Click `/top-attackers` → Try it out → Execute. Point at JSON.

> "Real data from my SQLite database, aggregated with SQL GROUP BY, served as JSON. And it's covered by a 21-test pytest suite that runs automatically on every push via GitHub Actions."

### [2:30–3:10] Move 4 — Dashboard

*Switch to browser: Streamlit dashboard at localhost:8501*

> "And here's the analyst view — a Streamlit dashboard that consumes the API, not the database directly. So the storage layer could be swapped without touching the UI. KPI tiles, incidents by severity, top attackers, and a filterable incident queue with drill-down evidence. This is what a SOC manager glances at in the morning."

Click one incident open to show the evidence expansion.

### [3:10–3:30] Closer

*Back to terminal or face to camera*

> "One more thing — I use this tool daily through a drill mode I built. Eight scenario logs it randomly deals for me to diagnose, then grades my answer. Two are deliberately designed to slip past my current rules — a slow brute force and a distributed botnet. Fixing those detections is on the roadmap. Repo link's in the description. Thanks for watching."

---

## Recording tips

- **Two takes minimum.** First take almost always sucks. Second is usually usable.
- **Read the script through once out loud before recording.** Marks the words you stumble on.
- **Speak 15% slower than feels natural.** Nervous energy makes you fast; recorded video makes speed feel frantic.
- **Don't apologize on video.** If you flub a word, keep going — you can edit or just re-record that section.
- **No music, no fancy intro.** Recruiters click past intro animations and never come back.

## After you record

- [ ] Upload to YouTube as **Unlisted** (link-only, doesn't show up in search)
- [ ] Video description: 1 sentence + repo URL
- [ ] Copy the video URL into the README's front-page badge link
- [ ] Add the URL to your LinkedIn Featured section
- [ ] Test the README link from a private browser window to verify it works

That's it. Ship it.
