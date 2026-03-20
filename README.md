# ICS/OT Threat Intelligence Dashboard

A portfolio project for studying ICS/OT cybersecurity threat actors and their tactics, techniques, and procedures (TTPs) mapped to the MITRE ATT&CK® for Industrial Control Systems framework.

Live data is pulled directly from the official MITRE ATT&CK STIX 2.1 dataset on every load — no static snapshots, always current.

---

## Features

### Threat Actors & TTPs
Browse every threat group tracked in the MITRE ATT&CK for ICS knowledge base. Select any actor to see:
- Full profile with aliases and description
- Tactic phase coverage breakdown
- Complete technique list with ICS-specific IDs (T0xxx)
- Export to ATT&CK Navigator layer JSON for use in the official Navigator tool

### Campaigns
Explore documented ICS attack campaigns such as the 2015/2016/2022 Ukraine electric power attacks and the TRITON/TRISIS incident. Each campaign shows:
- Attributed threat groups with direct links to their TTP profiles
- Techniques used during the campaign
- Malware and tools deployed
- Filter by target sector (Energy, Oil & Gas, Water & Wastewater, Chemical, Defense Industrial Base)

### ICS ATT&CK Matrix
The full MITRE ATT&CK for ICS matrix rendered as a scrollable heatmap. When a threat actor is selected, their techniques highlight across the matrix so you can see tactic coverage at a glance. Click any technique for a detail panel showing description, tactic mappings, and which groups use it.

### Kill Chain Visualizer
Select a threat actor to see their techniques organized into sequential attack phases, showing how an adversary moves from initial access through to impact in an ICS environment.

### Compare Groups
Pick any two threat actors and see a three-column breakdown:
- Techniques unique to Group A
- Techniques shared by both groups
- Techniques unique to Group B

Useful for understanding overlap between suspected nation-state actors or identifying shared tooling. Includes an export to a combined ATT&CK Navigator layer.

---

## Tech Stack

| Layer | Technology |
|---|---|
| Framework | React 18 with Vite |
| Language | JavaScript (JSX) |
| Styling | Inline styles (no CSS framework) |
| Data | MITRE ATT&CK STIX 2.1 JSON |
| Data transport | Fetch API via jsDelivr CDN mirror |
| Data format | STIX 2.1 (intrusion-set, attack-pattern, campaign, relationship objects) |

---

## Data Source

All threat intelligence data is sourced from the official MITRE ATT&CK STIX 2.1 repository:

**[github.com/mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data)**

The app fetches `ics-attack.json` on load via the jsDelivr CDN, which mirrors the GitHub repository with proper CORS headers. A fallback to the raw GitHub URL is attempted if the CDN request fails.

The dataset includes:
- `intrusion-set` objects — threat actor groups
- `attack-pattern` objects — ICS techniques (T0xxx IDs)
- `x-mitre-tactic` objects — tactic phases
- `campaign` objects — named attack campaigns
- `relationship` objects — links between groups, techniques, campaigns, and software
- `malware` and `tool` objects — ICS-specific malware and tooling

Sector tags on campaigns are manually curated based on public reporting, as the MITRE STIX format does not include a native sector field.

---

## ATT&CK Navigator Export

The export feature generates a valid ATT&CK Navigator layer JSON (spec version 4.5) compatible with the official [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).

To use an exported layer:
1. Open the ATT&CK Navigator
2. Click **Open Existing Layer**
3. Select **Upload from local** and load the exported `.json` file

The layer will highlight all techniques attributed to the selected group in the ICS matrix.

---

## Running Locally

```bash
npm create vite@latest ics-threat-dashboard -- --template react
cd ics-threat-dashboard
npm install
# replace src/App.jsx with the dashboard source
npm run dev
```

Open `http://localhost:5173` in your browser.

---

## Notes

- The MITRE ATT&CK for ICS dataset contains a smaller number of groups with formally mapped ICS techniques compared to the Enterprise dataset. Many threat actors known to target ICS/OT environments (Sandworm, APT33, Dragonfly) have their primary profiles in the Enterprise dataset with ICS-relevant activity documented there.
- Sector tagging on campaigns is based on open-source reporting and is not exhaustive. Contributions and corrections are welcome.
- MITRE updates the ATT&CK dataset twice a year (April and October). The app will automatically reflect new releases on next load.

---

## References

- [MITRE ATT&CK for ICS](https://attack.mitre.org/matrices/ics/)
- [ATT&CK STIX Data Repository](https://github.com/mitre-attack/attack-stix-data)
- [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator)
- [STIX 2.1 Specification](https://oasis-open.github.io/cti-documentation/stix/intro)
- [ICS-CERT Advisories](https://www.cisa.gov/ics-advisories)
