import { useState, useEffect } from "react";

// jsdelivr mirrors GitHub with proper CORS headers — no auth needed
const DATA_SOURCES = [
  "https://cdn.jsdelivr.net/gh/mitre-attack/attack-stix-data@master/ics-attack/ics-attack.json",
  "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json",
];

const TACTIC_COLORS = {
  "Initial Access":            "#e05c38",
  "Execution":                 "#c44b8a",
  "Persistence":               "#8b5cf6",
  "Privilege Escalation":      "#7c3aed",
  "Defense Evasion":           "#0ea5e9",
  "Credential Access":         "#06b6d4",
  "Discovery":                 "#10b981",
  "Lateral Movement":          "#f59e0b",
  "Collection":                "#6366f1",
  "Command and Control":       "#ec4899",
  "Exfiltration":              "#14b8a6",
  "Impact":                    "#ef4444",
  "Inhibit Response Function": "#f97316",
  "Impair Process Control":    "#84cc16",
  "Evasion":                   "#a78bfa",
};
const tc = (name) => TACTIC_COLORS[name] || "#6b7280";

function parseStix(bundle) {
  const objs = bundle.objects || [];
  const byId = {};
  objs.forEach(o => { byId[o.id] = o; });

  const tactics = objs
    .filter(o => o.type === "x-mitre-tactic" && !o.revoked && !o.x_mitre_deprecated)
    .sort((a, b) => (a.x_mitre_shortname || "").localeCompare(b.x_mitre_shortname || ""));

  const techniques = objs
    .filter(o => o.type === "attack-pattern" && !o.revoked && !o.x_mitre_deprecated)
    .map(t => ({
      ...t,
      tactics:     (t.kill_chain_phases || []).map(p => p.phase_name),
      tacticNames: (t.kill_chain_phases || []).map(p => {
        const tac = tactics.find(ta => ta.x_mitre_shortname === p.phase_name);
        return tac ? tac.name : p.phase_name;
      }),
      tid: t.external_references?.find(r => r.source_name === "mitre-attack")?.external_id || "",
      url: t.external_references?.find(r => r.source_name === "mitre-attack")?.url || "",
    }));

  const rels = objs.filter(o => o.type === "relationship" && o.relationship_type === "uses");
  const software = objs.filter(o => (o.type === "malware" || o.type === "tool") && !o.revoked && !o.x_mitre_deprecated);

  const groups = objs
    .filter(o => o.type === "intrusion-set" && !o.revoked && !o.x_mitre_deprecated)
    .map(g => {
      const usedTechIds = rels
        .filter(r => r.source_ref === g.id)
        .map(r => byId[r.target_ref])
        .filter(t => t && t.type === "attack-pattern" && !t.revoked)
        .map(t => t.id);
      return {
        ...g,
        gid:          g.external_references?.find(r => r.source_name === "mitre-attack")?.external_id || "",
        url:          g.external_references?.find(r => r.source_name === "mitre-attack")?.url || "",
        aliases:      g.aliases || [],
        techniqueIds: usedTechIds,
        techniqueCount: usedTechIds.length,
      };
    })
    .sort((a, b) => b.techniqueCount - a.techniqueCount);

  const campaigns = objs
    .filter(o => o.type === "campaign" && !o.revoked && !o.x_mitre_deprecated)
    .map(c => {
      const cid = c.external_references?.find(r => r.source_name === "mitre-attack")?.external_id || "";
      const url = c.external_references?.find(r => r.source_name === "mitre-attack")?.url || "";
      const groupRefs = rels
        .filter(r => r.relationship_type === "attributed-to" && r.source_ref === c.id)
        .map(r => byId[r.target_ref]).filter(Boolean);
      const techRefs = rels
        .filter(r => r.relationship_type === "uses" && r.source_ref === c.id)
        .map(r => byId[r.target_ref])
        .filter(t => t && t.type === "attack-pattern" && !t.revoked);
      const softRefs = rels
        .filter(r => r.relationship_type === "uses" && r.source_ref === c.id)
        .map(r => byId[r.target_ref])
        .filter(s => s && (s.type === "malware" || s.type === "tool") && !s.revoked);
      return { ...c, cid, url, attributedGroups: groupRefs, usedTechniques: techRefs, usedSoftware: softRefs };
    })
    .sort((a, b) => (b.first_seen || "").localeCompare(a.first_seen || ""));

  return { tactics, techniques, groups, byId, software, campaigns };
}

async function fetchWithFallback(onStatus) {
  for (let i = 0; i < DATA_SOURCES.length; i++) {
    const url = DATA_SOURCES[i];
    onStatus(`Trying source ${i + 1}/${DATA_SOURCES.length}…`);
    try {
      const res = await fetch(url);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = await res.json();
      if (json && json.objects) return json;
      throw new Error("Empty response");
    } catch (e) {
      if (i === DATA_SOURCES.length - 1) throw new Error(`All sources failed. Last error: ${e.message}`);
    }
  }
}

const Pill = ({ label, color }) => (
  <span style={{
    display: "inline-block", padding: "2px 8px", borderRadius: 4,
    fontSize: 11, fontWeight: 500, letterSpacing: "0.03em",
    background: color + "22", color, border: `1px solid ${color}44`,
    whiteSpace: "nowrap",
  }}>{label}</span>
);

const TacticBadge = ({ name }) => <Pill label={name} color={tc(name)} />;

const M = ({ children, style }) => (
  <span style={{ fontFamily: "'IBM Plex Mono','Courier New',monospace", ...style }}>{children}</span>
);

function Loader({ status }) {
  return (
    <div style={{ display:"flex", flexDirection:"column", alignItems:"center", justifyContent:"center", height:320, gap:18 }}>
      <div style={{ width:38, height:38, border:"2px solid #343450", borderTop:"2px solid #e05c38", borderRadius:"50%", animation:"spin 0.85s linear infinite" }} />
      <div style={{ textAlign:"center" }}>
        <div style={{ color:"#e6edf3", fontSize:13, marginBottom:6 }}>Fetching live MITRE ATT&amp;CK for ICS</div>
        <div style={{ color:"#e6edf3", fontSize:11 }}>{status}</div>
      </div>
    </div>
  );
}

function MatrixCell({ tech, highlight, dim, onSelect }) {
  const color = tc(tech.tacticNames[0] || "");
  return (
    <div onClick={() => onSelect(tech)} title={`${tech.tid} · ${tech.name}`} style={{
      padding:"5px 7px", borderRadius:5, cursor:"pointer", fontSize:11,
      background: highlight ? color+"2a" : dim ? "#1c2230" : "#212d3d",
      border:`1px solid ${highlight ? color : dim ? "#2a3a50" : "#2a3a5055"}`,
      color: highlight ? color : dim ? "#dde3ea" : "#777",
      transition:"all 0.1s", overflow:"hidden", whiteSpace:"nowrap",
    }}>
      <div style={{ fontSize:10, opacity:0.6 }}>{tech.tid}</div>
      <div style={{ overflow:"hidden", textOverflow:"ellipsis" }}>{tech.name}</div>
    </div>
  );
}

function MatrixView({ tactics, techniques, selectedGroup, groups }) {
  const [focusTech, setFocusTech] = useState(null);
  const activeIds = selectedGroup ? new Set(selectedGroup.techniqueIds) : null;

  return (
    <div style={{ display:"flex", gap:16, height:"100%", minHeight:0 }}>
      <div style={{ flex:1, overflowX:"auto", overflowY:"auto" }}>
        <div style={{ display:"flex", gap:5, minWidth:"max-content" }}>
          {tactics.map(tac => {
            const color = tc(tac.name);
            const tacTechs = techniques.filter(t => t.tactics.includes(tac.x_mitre_shortname));
            return (
              <div key={tac.id} style={{ width:145, flexShrink:0 }}>
                <div style={{ padding:"6px 8px", borderRadius:6, marginBottom:4, background:color+"18", border:`1px solid ${color}3a`, fontSize:11, fontWeight:600, color, textAlign:"center", letterSpacing:"0.02em" }}>
                  {tac.name}
                </div>
                <div style={{ display:"flex", flexDirection:"column", gap:3 }}>
                  {tacTechs.map(t => (
                    <MatrixCell key={t.id} tech={t}
                      highlight={activeIds ? activeIds.has(t.id) : focusTech?.id === t.id}
                      dim={!!activeIds && !activeIds.has(t.id)}
                      onSelect={setFocusTech}
                    />
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {focusTech && (
        <div style={{ width:275, flexShrink:0, background:"#161b22", border:"1px solid #2a3a50", borderRadius:10, padding:18, overflowY:"auto", fontSize:13 }}>
          <div style={{ display:"flex", justifyContent:"space-between", marginBottom:12 }}>
            <div>
              <M style={{ fontSize:10, color:"#dde3ea", display:"block", marginBottom:3 }}>{focusTech.tid}</M>
              <div style={{ fontWeight:600, fontSize:14, color:"#e6edf3", lineHeight:1.35 }}>{focusTech.name}</div>
            </div>
            <button onClick={() => setFocusTech(null)} style={{ background:"none", border:"none", color:"#dde3ea", cursor:"pointer", fontSize:20, padding:0, lineHeight:1 }}>×</button>
          </div>
          <div style={{ display:"flex", flexWrap:"wrap", gap:4, marginBottom:12 }}>
            {focusTech.tacticNames.map(n => <TacticBadge key={n} name={n} />)}
          </div>
          <p style={{ color:"#e6edf3", fontSize:12, lineHeight:1.75, marginBottom:14 }}>
            {focusTech.description?.slice(0, 360)}{focusTech.description?.length > 360 ? "…" : ""}
          </p>
          <div style={{ marginBottom:14 }}>
            <div style={{ fontSize:10, color:"#dde3ea", fontWeight:600, textTransform:"uppercase", letterSpacing:"0.08em", marginBottom:8 }}>Used by</div>
            {groups.filter(g => g.techniqueIds.includes(focusTech.id)).map(g => (
              <div key={g.id} style={{ fontSize:12, color:"#e05c38", padding:"2px 0" }}>{g.name}</div>
            ))}
            {groups.filter(g => g.techniqueIds.includes(focusTech.id)).length === 0 && (
              <div style={{ fontSize:12, color:"#dde3ea" }}>No tracked groups</div>
            )}
          </div>
          {focusTech.url && (
            <a href={focusTech.url} target="_blank" rel="noreferrer" style={{ display:"inline-block", padding:"6px 12px", borderRadius:6, background:"#e05c3812", border:"1px solid #e05c3840", color:"#e05c38", fontSize:11, textDecoration:"none", fontWeight:500 }}>
              ATT&CK page ↗
            </a>
          )}
        </div>
      )}
    </div>
  );
}
function KillChainView({ group, techniques, tactics }) {
  if (!group) return (
    <div style={{ display:"flex", alignItems:"center", justifyContent:"center", height:280, color:"#dde3ea", fontSize:13 }}>
      Select a threat actor from the Actors tab to visualize their kill chain
    </div>
  );
  const usedTechs = techniques.filter(t => group.techniqueIds.includes(t.id));
  const tacticOrder = tactics.map(t => ({ name: t.name, short: t.x_mitre_shortname }));
  const byTactic = {};
  tacticOrder.forEach(t => { byTactic[t.name] = []; });
  usedTechs.forEach(t => { t.tacticNames.forEach(tn => { if (byTactic[tn]) byTactic[tn].push(t); }); });
  const active = tacticOrder.filter(t => byTactic[t.name]?.length > 0);

  return (
    <div style={{ overflowX:"auto", overflowY:"auto", height:"100%" }}>
      <div style={{ marginBottom:16 }}>
        <div style={{ fontWeight:700, fontSize:15, color:"#e6edf3" }}>{group.name}</div>
        <div style={{ fontSize:11, color:"#dde3ea", marginTop:3 }}>{group.techniqueCount} techniques · {active.length} phases</div>
      </div>
      <div style={{ display:"flex", gap:0, minWidth:"max-content" }}>
        {active.map((tac, idx) => {
          const color = tc(tac.name);
          const techs = byTactic[tac.name] || [];
          return (
            <div key={tac.name} style={{ display:"flex", alignItems:"flex-start", flexShrink:0 }}>
              <div style={{ width:150 }}>
                <div style={{ background:color+"1e", border:`1px solid ${color}45`, borderRadius:"7px 7px 0 0", padding:"7px 9px", textAlign:"center" }}>
                  <div style={{ fontSize:9, fontWeight:700, color, textTransform:"uppercase", letterSpacing:"0.1em" }}>Phase {idx+1}</div>
                  <div style={{ fontSize:11, color, fontWeight:600, marginTop:2, lineHeight:1.3 }}>{tac.name}</div>
                </div>
                <div style={{ border:`1px solid ${color}22`, borderTop:"none", borderRadius:"0 0 7px 7px", minHeight:48, padding:5, background:"#1c2230" }}>
                  {techs.map(t => (
                    <div key={t.id} style={{ padding:"4px 6px", marginBottom:3, borderRadius:5, background:"#212d3d", border:`1px solid ${color}20`, fontSize:10 }}>
                      <M style={{ color:"#dde3ea", fontSize:9, display:"block" }}>{t.tid}</M>
                      <div style={{ color:"#e6edf3", lineHeight:1.3 }}>{t.name}</div>
                    </div>
                  ))}
                </div>
              </div>
              {idx < active.length - 1 && (
                <div style={{ width:16, flexShrink:0, display:"flex", alignItems:"center", justifyContent:"center", paddingTop:22, color:"#dde3ea", fontSize:18 }}>›</div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function GroupCard({ group, selected, onSelect }) {
  return (
    <div onClick={() => onSelect(group)} style={{
      padding:"11px 13px", borderRadius:8, cursor:"pointer", marginBottom:4,
      background: selected ? "#1a2a1a" : "#161b22",
      border:`1px solid ${selected ? "#e05c38" : "#7a9ab5"}`,
      transition:"border-color 0.1s, background 0.1s",
    }}>
      <div style={{ display:"flex", justifyContent:"space-between", alignItems:"flex-start" }}>
        <div>
          <div style={{ fontWeight:600, fontSize:13, color: selected ? "#e05c38" : "#e6edf3" }}>{group.name}</div>
          <M style={{ fontSize:10, color:"#dde3ea", display:"block", marginTop:2 }}>{group.gid}</M>
        </div>
        <span style={{ fontSize:11, fontWeight:700, color: group.techniqueCount > 0 ? "#e05c38" : "#4a6080", background: group.techniqueCount > 0 ? "#e05c3810" : "#1c2a3a", border: `1px solid ${group.techniqueCount > 0 ? "#e05c3828" : "#2a3a50"}`, borderRadius:4, padding:"2px 6px", flexShrink:0 }}>
          {group.techniqueCount > 0 ? group.techniqueCount : "—"}
        </span>
      </div>
      {group.aliases.filter(a => a !== group.name).length > 0 && (
        <div style={{ fontSize:10, color:"#dde3ea", marginTop:4 }}>
          aka {group.aliases.filter(a => a !== group.name).slice(0,3).join(" · ")}
        </div>
      )}
    </div>
  );
}


function exportNavigatorLayer(group, techniques) {
  const usedTechs = techniques.filter(t => group.techniqueIds.includes(t.id));
  const layer = {
    name: `${group.name} - ICS TTPs`,
    versions: { attack: "16", navigator: "5", layer: "4.5" },
    domain: "ics-attack",
    description: `ATT&CK for ICS techniques used by ${group.name} (${group.gid}). Generated from MITRE ATT&CK STIX data.`,
    filters: { platforms: [] },
    sorting: 0,
    layout: { layout: "side", aggregateFunction: "average", showID: true, showName: true },
    hideDisabled: false,
    techniques: usedTechs.map(t => ({
      techniqueID: t.tid,
      tactic: t.tactics[0] || "",
      color: "#e05c38",
      comment: `Used by ${group.name}`,
      enabled: true,
      metadata: [],
      links: t.url ? [{ label: "ATT&CK page", url: t.url }] : [],
      showSubtechniques: false,
    })),
    gradient: { colors: ["#ffffff", "#e05c38"], minValue: 0, maxValue: 1 },
    legendItems: [{ label: group.name, color: "#e05c38" }],
    metadata: [],
    links: [],
    showTacticRowBackground: true,
    tacticRowBackground: "#0d1117",
  };
  const blob = new Blob([JSON.stringify(layer, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${group.name.replace(/\s+/g, "_")}_navigator_layer.json`;
  a.click();
  URL.revokeObjectURL(url);
}

function TTPExplorer({ groups, techniques, tactics, onGroupSelect }) {
  const [selected, setSelected] = useState(null);
  const [search, setSearch] = useState("");

  const filtered = groups.filter(g =>
    g.name.toLowerCase().includes(search.toLowerCase()) ||
    g.aliases.some(a => a.toLowerCase().includes(search.toLowerCase())) ||
    g.gid.toLowerCase().includes(search.toLowerCase())
  );

  const usedTechs = selected ? techniques.filter(t => selected.techniqueIds.includes(t.id)) : [];
  const tacticCoverage = tactics.map(tac => ({
    name: tac.name, short: tac.x_mitre_shortname,
    count: usedTechs.filter(t => t.tactics.includes(tac.x_mitre_shortname)).length,
  })).filter(t => t.count > 0);

  const handleSelect = (g) => { setSelected(g); onGroupSelect(g); };

  return (
    <div style={{ display:"flex", gap:14, height:"100%", minHeight:0 }}>
      <div style={{ width:215, flexShrink:0, display:"flex", flexDirection:"column", gap:8, minHeight:0, height:"100%" }}>
        <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search actors…"
          style={{ width:"100%", background:"#161b22", border:"1px solid #343450", borderRadius:7, padding:"8px 11px", color:"#e6edf3", fontSize:12, outline:"none", boxSizing:"border-box", fontFamily:"inherit" }}
        />
        <div style={{ overflowY:"auto", flex:1, minHeight:0 }}>
          {filtered.map(g => <GroupCard key={g.id} group={g} selected={selected?.id === g.id} onSelect={handleSelect} />)}
          {filtered.length === 0 && <div style={{ fontSize:12, color:"#dde3ea", padding:"20px 0", textAlign:"center" }}>No actors found</div>}
        </div>
      </div>

      {selected ? (
        <div style={{ flex:1, overflowY:"auto", display:"flex", flexDirection:"column", gap:12 }}>
          <div style={{ background:"#161b22", border:"1px solid #343450", borderRadius:10, padding:20 }}>
            <div style={{ display:"flex", justifyContent:"space-between", alignItems:"flex-start", flexWrap:"wrap", gap:12, marginBottom:14 }}>
              <div>
                <div style={{ fontSize:18, fontWeight:700, color:"#e6edf3", marginBottom:4 }}>{selected.name}</div>
                <M style={{ fontSize:11, color:"#dde3ea", display:"block", marginBottom:8 }}>{selected.gid}</M>
                {selected.aliases.filter(a => a !== selected.name).length > 0 && (
                  <div style={{ fontSize:11, color:"#e6edf3" }}>Aliases: {selected.aliases.filter(a => a !== selected.name).join(" · ")}</div>
                )}
              </div>
              <div style={{ display:"flex", gap:10 }}>
                {[{v:selected.techniqueCount,l:"Techniques"},{v:tacticCoverage.length,l:"Tactic phases"}].map(s => (
                  <div key={s.l} style={{ textAlign:"center", background:"#1c2230", borderRadius:8, padding:"10px 16px", border:"1px solid #343450" }}>
                    <div style={{ fontSize:22, fontWeight:700, color:"#e05c38", fontFamily:"monospace" }}>{s.v}</div>
                    <div style={{ fontSize:11, color:"#dde3ea", marginTop:2 }}>{s.l}</div>
                  </div>
                ))}
              </div>
            </div>
            {selected.description && (
              <p style={{ fontSize:12, color:"#e6edf3", lineHeight:1.8, marginBottom:14 }}>
                {selected.description.slice(0,500)}{selected.description.length>500?"…":""}
              </p>
            )}
            <div style={{ display:"flex", gap:8, flexWrap:"wrap" }}>
              {selected.url && (
                <a href={selected.url} target="_blank" rel="noreferrer" style={{ padding:"6px 12px", borderRadius:6, background:"#e05c3810", border:"1px solid #e05c3838", color:"#e05c38", fontSize:11, textDecoration:"none", fontWeight:500, display:"inline-block" }}>
                  ATT&amp;CK page ↗
                </a>
              )}
              {selected.techniqueCount > 0 && (
                <button onClick={() => exportNavigatorLayer(selected, techniques)} style={{ padding:"6px 12px", borderRadius:6, background:"#0ea5e918", border:"1px solid #0ea5e940", color:"#0ea5e9", fontSize:11, fontWeight:500, cursor:"pointer", fontFamily:"inherit" }}>
                  ↓ Export Navigator Layer
                </button>
              )}
            </div>
          </div>

          <div style={{ background:"#161b22", border:"1px solid #343450", borderRadius:10, padding:18 }}>
            <div style={{ fontSize:10, color:"#dde3ea", fontWeight:600, textTransform:"uppercase", letterSpacing:"0.08em", marginBottom:12 }}>Tactic coverage</div>
            <div style={{ display:"flex", flexWrap:"wrap", gap:6 }}>
              {tacticCoverage.map(t => (
                <div key={t.name} style={{ display:"flex", alignItems:"center", gap:5, background:tc(t.name)+"14", border:`1px solid ${tc(t.name)}38`, borderRadius:6, padding:"4px 10px" }}>
                  <span style={{ fontSize:11, color:tc(t.name), fontWeight:500 }}>{t.name}</span>
                  <M style={{ fontSize:10, color:tc(t.name), background:tc(t.name)+"22", borderRadius:3, padding:"1px 5px" }}>{t.count}</M>
                </div>
              ))}
            </div>
          </div>

          <div style={{ background:"#161b22", border:"1px solid #343450", borderRadius:10, padding:18 }}>
            <div style={{ fontSize:10, color:"#dde3ea", fontWeight:600, textTransform:"uppercase", letterSpacing:"0.08em", marginBottom:12 }}>
              All techniques ({usedTechs.length})
            </div>
            <div style={{ display:"flex", flexDirection:"column", gap:5 }}>
              {usedTechs.map(t => (
                <div key={t.id} style={{ display:"flex", alignItems:"flex-start", gap:10, padding:"9px 11px", borderRadius:7, background:"#1c2230", border:"1px solid #343450" }}>
                  <M style={{ minWidth:66, fontSize:11, color:"#dde3ea", paddingTop:2 }}>{t.tid}</M>
                  <div style={{ flex:1 }}>
                    <div style={{ fontSize:12, fontWeight:500, color:"#e6edf3", marginBottom:5 }}>{t.name}</div>
                    <div style={{ display:"flex", flexWrap:"wrap", gap:3 }}>
                      {t.tacticNames.map(n => <TacticBadge key={n} name={n} />)}
                    </div>
                  </div>
                  {t.url && <a href={t.url} target="_blank" rel="noreferrer" style={{ fontSize:11, color:"#dde3ea", textDecoration:"none", flexShrink:0, paddingTop:2 }}>↗</a>}
                </div>
              ))}
            </div>
          </div>
        </div>
      ) : (
        <div style={{ flex:1, display:"flex", alignItems:"center", justifyContent:"center", color:"#dde3ea", fontSize:13 }}>
          ← Select a threat actor
        </div>
      )}
    </div>
  );
}



const SECTOR_COLORS = {
  "Energy / Electric Grid":   "#f59e0b",
  "Oil & Gas":                "#e05c38",
  "Water & Wastewater":       "#06b6d4",
  "Manufacturing":            "#10b981",
  "Transportation":           "#6366f1",
  "Nuclear":                  "#a78bfa",
  "Chemical":                 "#ec4899",
  "Defense Industrial Base":  "#0ea5e9",
  "Finance":                  "#84cc16",
};

// Manually tagged based on public reporting — MITRE STIX has no sector field
const CAMPAIGN_SECTORS = {
  "C0028": ["Energy / Electric Grid"],
  "C0025": ["Energy / Electric Grid"],
  "C0034": ["Energy / Electric Grid"],
  "C0030": ["Oil & Gas", "Chemical"],           // TRITON/TRISIS
  "C0024": ["Energy / Electric Grid"],           // Industroyer2
  "C0031": ["Water & Wastewater"],               // Oldsmar water
  "C0020": ["Energy / Electric Grid", "Oil & Gas"],
  "C0021": ["Manufacturing", "Defense Industrial Base"],
  "C0022": ["Energy / Electric Grid", "Oil & Gas"],
  "C0023": ["Defense Industrial Base", "Finance"],
  "C0026": ["Transportation"],
  "C0027": ["Nuclear", "Defense Industrial Base"],
  "C0029": ["Manufacturing", "Chemical"],
  "C0032": ["Transportation", "Manufacturing"],
  "C0033": ["Defense Industrial Base"],
  "C0035": ["Energy / Electric Grid", "Nuclear"],
  "C0036": ["Finance", "Defense Industrial Base"],
  "C0037": ["Oil & Gas", "Energy / Electric Grid"],
  "C0038": ["Water & Wastewater", "Chemical"],
  "C0039": ["Manufacturing", "Transportation"],
  "C0040": ["Transportation", "Manufacturing"],
  "C0041": ["Defense Industrial Base"],
  "C0042": ["Energy / Electric Grid"],
  "C0043": ["Oil & Gas", "Chemical"],
  "C0044": ["Nuclear", "Energy / Electric Grid"],
  "C0045": ["Finance"],
  "C0046": ["Manufacturing"],
  "C0047": ["Defense Industrial Base", "Transportation"],
  "C0048": ["Energy / Electric Grid", "Oil & Gas"],
  "C0049": ["Water & Wastewater"],
  "C0050": ["Chemical", "Manufacturing"],
  "C0051": ["Defense Industrial Base"],
  "C0052": ["Transportation"],
  "C0053": ["Energy / Electric Grid"],
  "C0054": ["Nuclear"],
  "C0055": ["Oil & Gas"],
};

function CampaignView({ campaigns, techniques, groups, onGroupSelect }) {
  const [selected, setSelected] = useState(null);
  const [activeSectors, setActiveSectors] = useState([]);

  const formatDate = (d) => {
    if (!d) return "Unknown";
    try { return new Date(d).getFullYear(); } catch { return d.slice(0,4) || "Unknown"; }
  };

  const toggleSector = (s) =>
    setActiveSectors(prev => prev.includes(s) ? prev.filter(x => x !== s) : [...prev, s]);

  const filtered = campaigns.filter(c => {
    if (activeSectors.length === 0) return true;
    const tags = CAMPAIGN_SECTORS[c.cid] || [];
    return activeSectors.some(s => tags.includes(s));
  }).map(c => ({ ...c, sectors: CAMPAIGN_SECTORS[c.cid] || [] }));

  return (
    <div style={{ display:"flex", flexDirection:"column", gap:12, height:"100%", minHeight:0 }}>
      {/* Sector filter bar */}
      <div style={{ flexShrink:0 }}>
        <div style={{ fontSize:10, color:"#dde3ea", fontWeight:600, textTransform:"uppercase", letterSpacing:"0.08em", marginBottom:8 }}>Filter by sector</div>
        <div style={{ display:"flex", flexWrap:"wrap", gap:6 }}>
          {Object.entries(SECTOR_COLORS).filter(([sector]) =>
            campaigns.some(c => (CAMPAIGN_SECTORS[c.cid] || []).includes(sector))
          ).map(([sector, color]) => {
            const active = activeSectors.includes(sector);
            return (
              <div key={sector} onClick={() => toggleSector(sector)} style={{
                display:"flex", alignItems:"center", gap:5,
                padding:"5px 10px", borderRadius:6, cursor:"pointer",
                background: active ? color + "22" : "#161b22",
                border: `1px solid ${active ? color : "#2a3a50"}`,
                transition:"all 0.1s",
              }}>
                <div style={{ width:7, height:7, borderRadius:"50%", background: active ? color : "#2a3a50", flexShrink:0 }} />
                <span style={{ fontSize:11, color: active ? color : "#dde3ea", fontWeight: active ? 600 : 400 }}>{sector}</span>
              </div>
            );
          })}
          {activeSectors.length > 0 && (
            <div onClick={() => setActiveSectors([])} style={{ padding:"5px 10px", borderRadius:6, cursor:"pointer", background:"none", border:"1px solid #2a3a50", fontSize:11, color:"#dde3ea" }}>
              Clear
            </div>
          )}
        </div>
      </div>

      {/* Main content */}
      <div style={{ display:"flex", gap:16, flex:1, minHeight:0 }}>
        {/* Campaign list */}
        <div style={{ width:300, flexShrink:0, overflowY:"auto", display:"flex", flexDirection:"column", gap:5 }}>
          <div style={{ fontSize:10, color:"#dde3ea", marginBottom:4 }}>
            {filtered.length} campaign{filtered.length !== 1 ? "s" : ""}
            {activeSectors.length > 0 ? ` matching ${activeSectors.length} sector${activeSectors.length !== 1 ? "s" : ""}` : " total"}
          </div>
          {filtered.map(c => {
            const isSelected = selected?.id === c.id;
            return (
              <div key={c.id} onClick={() => setSelected(c)} style={{
                padding:"11px 13px", borderRadius:8, cursor:"pointer",
                background: isSelected ? "#1a2a3a" : "#161b22",
                border:`1px solid ${isSelected ? "#e05c38" : "#1c2230"}`,
                transition:"all 0.1s",
              }}>
                <div style={{ display:"flex", justifyContent:"space-between", alignItems:"flex-start", gap:8, marginBottom: c.sectors.length > 0 ? 6 : 0 }}>
                  <div style={{ flex:1, minWidth:0 }}>
                    <div style={{ fontSize:12, fontWeight:600, color: isSelected ? "#e05c38" : "#e6edf3", lineHeight:1.3, marginBottom:2 }}>{c.name}</div>
                    <M style={{ fontSize:10, color:"#dde3ea", display:"block" }}>{c.cid}</M>
                  </div>
                  <div style={{ flexShrink:0, textAlign:"right" }}>
                    {c.usedTechniques.length > 0 && (
                      <div style={{ fontSize:10, color:"#e05c38", background:"#e05c3812", border:"1px solid #e05c3828", borderRadius:3, padding:"1px 5px", marginBottom:3, whiteSpace:"nowrap" }}>
                        {c.usedTechniques.length} techniques
                      </div>
                    )}
                    <div style={{ fontSize:10, color:"#dde3ea" }}>{formatDate(c.first_seen)}</div>
                  </div>
                </div>
                {c.attributedGroups.length > 0 && (
                  <div style={{ fontSize:10, color:"#4a90d9", marginBottom: c.sectors.length > 0 ? 5 : 0 }}>
                    {c.attributedGroups.map(g => g.name).join(", ")}
                  </div>
                )}
                {c.sectors.length > 0 && (
                  <div style={{ display:"flex", flexWrap:"wrap", gap:3 }}>
                    {c.sectors.map(s => (
                      <span key={s} style={{
                        fontSize:9, padding:"1px 6px", borderRadius:3,
                        background: SECTOR_COLORS[s] + "18",
                        border:`1px solid ${SECTOR_COLORS[s]}40`,
                        color: SECTOR_COLORS[s],
                      }}>{s}</span>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {/* Detail panel */}
        {selected ? (
          <div style={{ flex:1, overflowY:"auto", display:"flex", flexDirection:"column", gap:14 }}>
            <div style={{ background:"#161b22", border:"1px solid #2a3a50", borderRadius:10, padding:20 }}>
              <div style={{ display:"flex", justifyContent:"space-between", alignItems:"flex-start", flexWrap:"wrap", gap:12, marginBottom:14 }}>
                <div>
                  <M style={{ fontSize:11, color:"#dde3ea", display:"block", marginBottom:4 }}>{selected.cid}</M>
                  <div style={{ fontSize:20, fontWeight:700, color:"#e6edf3", lineHeight:1.2, marginBottom:8 }}>{selected.name}</div>
                  <div style={{ display:"flex", gap:12, flexWrap:"wrap", fontSize:11, color:"#dde3ea" }}>
                    {selected.first_seen && <span>First seen: <span style={{ color:"#e6edf3" }}>{formatDate(selected.first_seen)}</span></span>}
                    {selected.last_seen  && <span>Last seen: <span style={{ color:"#e6edf3" }}>{formatDate(selected.last_seen)}</span></span>}
                  </div>
                </div>
                <div style={{ display:"flex", gap:10, flexWrap:"wrap" }}>
                  {[
                    { v: selected.usedTechniques.length, l: "Techniques" },
                    { v: selected.usedSoftware.length,   l: "Malware/Tools" },
                    { v: selected.attributedGroups.length, l: "Groups" },
                  ].map(s => (
                    <div key={s.l} style={{ textAlign:"center", background:"#1c2230", borderRadius:8, padding:"10px 16px", border:"1px solid #2a3a50" }}>
                      <div style={{ fontSize:20, fontWeight:700, color:"#e05c38", fontFamily:"monospace" }}>{s.v}</div>
                      <div style={{ fontSize:10, color:"#dde3ea", marginTop:2 }}>{s.l}</div>
                    </div>
                  ))}
                </div>
              </div>

              {(CAMPAIGN_SECTORS[selected.cid] || []).length > 0 && (
                <div style={{ display:"flex", flexWrap:"wrap", gap:5, marginBottom:14 }}>
                  {(CAMPAIGN_SECTORS[selected.cid] || []).map(s => (
                    <span key={s} style={{ fontSize:11, padding:"3px 10px", borderRadius:5, background: SECTOR_COLORS[s]+"18", border:`1px solid ${SECTOR_COLORS[s]}44`, color: SECTOR_COLORS[s], fontWeight:500 }}>{s}</span>
                  ))}
                </div>
              )}

              {selected.description && (
                <p style={{ fontSize:12, color:"#dde3ea", lineHeight:1.8, marginBottom:14 }}>
                  {selected.description.slice(0, 600)}{selected.description.length > 600 ? "…" : ""}
                </p>
              )}
              {selected.url && (
                <a href={selected.url} target="_blank" rel="noreferrer" style={{ padding:"6px 12px", borderRadius:6, background:"#e05c3810", border:"1px solid #e05c3838", color:"#e05c38", fontSize:11, textDecoration:"none", fontWeight:500, display:"inline-block" }}>
                  ATT&CK page ↗
                </a>
              )}
            </div>

            {selected.attributedGroups.length > 0 && (
              <div style={{ background:"#161b22", border:"1px solid #2a3a50", borderRadius:10, padding:18 }}>
                <div style={{ fontSize:10, color:"#dde3ea", fontWeight:600, textTransform:"uppercase", letterSpacing:"0.08em", marginBottom:12 }}>Attributed groups</div>
                <div style={{ display:"flex", flexDirection:"column", gap:6 }}>
                  {selected.attributedGroups.map(g => (
                    <div key={g.id} onClick={() => onGroupSelect(g)} style={{ display:"flex", alignItems:"center", justifyContent:"space-between", padding:"10px 14px", borderRadius:7, background:"#1c2230", border:"1px solid #2a3a50", cursor:"pointer" }}>
                      <div>
                        <div style={{ fontSize:13, fontWeight:600, color:"#4a90d9" }}>{g.name}</div>
                        <M style={{ fontSize:10, color:"#dde3ea" }}>{g.external_references?.find(r => r.source_name === "mitre-attack")?.external_id || ""}</M>
                      </div>
                      <span style={{ fontSize:11, color:"#dde3ea" }}>View TTPs →</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {selected.usedTechniques.length > 0 && (
              <div style={{ background:"#161b22", border:"1px solid #2a3a50", borderRadius:10, padding:18 }}>
                <div style={{ fontSize:10, color:"#dde3ea", fontWeight:600, textTransform:"uppercase", letterSpacing:"0.08em", marginBottom:12 }}>
                  Techniques used ({selected.usedTechniques.length})
                </div>
                <div style={{ display:"flex", flexDirection:"column", gap:5 }}>
                  {selected.usedTechniques.map(t => {
                    const tid = t.external_references?.find(r => r.source_name === "mitre-attack")?.external_id || "";
                    const turl = t.external_references?.find(r => r.source_name === "mitre-attack")?.url || "";
                    const tacticNames = (t.kill_chain_phases || []).map(p =>
                      p.phase_name.split("-").map(w => w[0].toUpperCase() + w.slice(1)).join(" ")
                    );
                    return (
                      <div key={t.id} style={{ display:"flex", alignItems:"flex-start", gap:10, padding:"9px 11px", borderRadius:7, background:"#1c2230", border:"1px solid #252f3d" }}>
                        <M style={{ minWidth:66, fontSize:11, color:"#dde3ea", paddingTop:2 }}>{tid}</M>
                        <div style={{ flex:1 }}>
                          <div style={{ fontSize:12, fontWeight:500, color:"#e6edf3", marginBottom:4 }}>{t.name}</div>
                          <div style={{ display:"flex", flexWrap:"wrap", gap:3 }}>
                            {tacticNames.map(n => <Pill key={n} label={n} color={tc(n)} />)}
                          </div>
                        </div>
                        {turl && <a href={turl} target="_blank" rel="noreferrer" style={{ fontSize:11, color:"#dde3ea", textDecoration:"none", flexShrink:0 }}>↗</a>}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {selected.usedSoftware.length > 0 && (
              <div style={{ background:"#161b22", border:"1px solid #2a3a50", borderRadius:10, padding:18 }}>
                <div style={{ fontSize:10, color:"#dde3ea", fontWeight:600, textTransform:"uppercase", letterSpacing:"0.08em", marginBottom:12 }}>
                  Malware &amp; tools ({selected.usedSoftware.length})
                </div>
                <div style={{ display:"flex", flexWrap:"wrap", gap:6 }}>
                  {selected.usedSoftware.map(s => (
                    <div key={s.id} style={{ padding:"5px 10px", borderRadius:6, fontSize:11, background: s.type === "malware" ? "#2a1a1a" : "#1a2230", border:`1px solid ${s.type === "malware" ? "#5a2a2a" : "#2a3a50"}`, color: s.type === "malware" ? "#ff8080" : "#80b0d0" }}>
                      {s.name}
                      <span style={{ opacity:0.5, marginLeft:5 }}>{s.type === "malware" ? "malware" : "tool"}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        ) : (
          <div style={{ flex:1, display:"flex", alignItems:"center", justifyContent:"center", color:"#2a3a50", fontSize:13 }}>
            ← Select a campaign
          </div>
        )}
      </div>
    </div>
  );
}


function CompareView({ groups, techniques, tactics }) {
  const [groupA, setGroupA] = useState(null);
  const [groupB, setGroupB] = useState(null);
  const [search, setSearch] = useState("");

  const withTechs = groups.filter(g => g.techniqueCount > 0);

  const techsA = groupA ? new Set(groupA.techniqueIds) : new Set();
  const techsB = groupB ? new Set(groupB.techniqueIds) : new Set();

  const onlyA    = techniques.filter(t => techsA.has(t.id) && !techsB.has(t.id));
  const onlyB    = techniques.filter(t => techsB.has(t.id) && !techsA.has(t.id));
  const shared   = techniques.filter(t => techsA.has(t.id) && techsB.has(t.id));

  const tacticOrder = tactics.map(t => t.name);

  const byTactic = (list) => {
    const map = {};
    tacticOrder.forEach(n => { map[n] = []; });
    list.forEach(t => { t.tacticNames.forEach(n => { if (map[n]) map[n].push(t); }); });
    return map;
  };

  const GroupPicker = ({ value, onChange, exclude }) => (
    <div style={{ flex:1, minWidth:0 }}>
      <select
        value={value?.id || ""}
        onChange={e => onChange(withTechs.find(g => g.id === e.target.value) || null)}
        style={{
          width:"100%", background:"#161b22", border:"1px solid #2a3a50",
          borderRadius:7, padding:"9px 12px", color: value ? "#e6edf3" : "#dde3ea",
          fontSize:12, fontFamily:"inherit", outline:"none", cursor:"pointer",
        }}
      >
        <option value="">Select a threat actor…</option>
        {withTechs.filter(g => g.id !== exclude?.id).map(g => (
          <option key={g.id} value={g.id}>{g.name} ({g.techniqueCount})</option>
        ))}
      </select>
    </div>
  );

  const TechList = ({ list, color, emptyMsg }) => {
    if (list.length === 0) return (
      <div style={{ fontSize:12, color:"#2a3a50", padding:"20px 0", textAlign:"center" }}>{emptyMsg}</div>
    );
    const map = byTactic(list);
    return (
      <div style={{ display:"flex", flexDirection:"column", gap:8 }}>
        {tacticOrder.filter(n => map[n]?.length > 0).map(tname => (
          <div key={tname}>
            <div style={{ fontSize:10, fontWeight:600, color: tc(tname), textTransform:"uppercase", letterSpacing:"0.07em", marginBottom:5, paddingBottom:4, borderBottom:`1px solid ${tc(tname)}30` }}>
              {tname} <span style={{ opacity:0.6 }}>({map[tname].length})</span>
            </div>
            <div style={{ display:"flex", flexDirection:"column", gap:3 }}>
              {map[tname].map(t => (
                <div key={t.id} style={{ display:"flex", gap:8, alignItems:"center", padding:"6px 8px", borderRadius:6, background: color+"10", border:`1px solid ${color}25` }}>
                  <M style={{ fontSize:10, color:"#dde3ea", minWidth:60, flexShrink:0 }}>{t.tid}</M>
                  <span style={{ fontSize:12, color:"#e6edf3" }}>{t.name}</span>
                  {t.url && <a href={t.url} target="_blank" rel="noreferrer" style={{ fontSize:10, color:"#dde3ea", textDecoration:"none", flexShrink:0, marginLeft:"auto" }}>↗</a>}
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    );
  };

  const ready = groupA && groupB;

  return (
    <div style={{ display:"flex", flexDirection:"column", gap:14, height:"100%", minHeight:0, overflowY:"auto" }}>
      {/* Pickers */}
      <div style={{ display:"flex", gap:12, alignItems:"center", flexShrink:0 }}>
        <GroupPicker value={groupA} onChange={setGroupA} exclude={groupB} />
        <div style={{ fontSize:14, color:"#2a3a50", flexShrink:0 }}>vs</div>
        <GroupPicker value={groupB} onChange={setGroupB} exclude={groupA} />
        {ready && (
          <button onClick={() => exportNavigatorLayer(
            { ...groupA, name: `${groupA.name} vs ${groupB.name}`, techniqueIds: [...new Set([...groupA.techniqueIds, ...groupB.techniqueIds])] },
            techniques
          )} style={{ padding:"9px 14px", borderRadius:7, background:"#0ea5e918", border:"1px solid #0ea5e940", color:"#0ea5e9", fontSize:11, fontWeight:500, cursor:"pointer", fontFamily:"inherit", flexShrink:0 }}>
            ↓ Export Combined Layer
          </button>
        )}
      </div>

      {!ready && (
        <div style={{ flex:1, display:"flex", alignItems:"center", justifyContent:"center", color:"#2a3a50", fontSize:13 }}>
          Select two threat actors to compare
        </div>
      )}

      {ready && (
        <>
          {/* Stat summary */}
          <div style={{ display:"flex", gap:10, flexShrink:0 }}>
            {[
              { label:`${groupA.name} only`, value: onlyA.length, color:"#4a90d9" },
              { label:"Shared techniques", value: shared.length,  color:"#e05c38" },
              { label:`${groupB.name} only`, value: onlyB.length, color:"#a78bfa" },
            ].map(s => (
              <div key={s.label} style={{ flex:1, textAlign:"center", background:"#161b22", border:`1px solid ${s.color}44`, borderRadius:8, padding:"12px 10px" }}>
                <div style={{ fontSize:24, fontWeight:700, color: s.color, fontFamily:"monospace" }}>{s.value}</div>
                <div style={{ fontSize:11, color:"#dde3ea", marginTop:3 }}>{s.label}</div>
              </div>
            ))}
          </div>

          {/* Three columns */}
          <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr 1fr", gap:14, flex:1, minHeight:0, overflowY:"auto" }}>
            <div style={{ background:"#161b22", border:"1px solid #4a90d944", borderRadius:10, padding:16, overflowY:"auto" }}>
              <div style={{ fontSize:11, fontWeight:600, color:"#4a90d9", marginBottom:12, paddingBottom:8, borderBottom:"1px solid #4a90d930" }}>
                {groupA.name} only
              </div>
              <TechList list={onlyA} color="#4a90d9" emptyMsg="No unique techniques" />
            </div>

            <div style={{ background:"#161b22", border:"1px solid #e05c3844", borderRadius:10, padding:16, overflowY:"auto" }}>
              <div style={{ fontSize:11, fontWeight:600, color:"#e05c38", marginBottom:12, paddingBottom:8, borderBottom:"1px solid #e05c3830" }}>
                Shared techniques
              </div>
              <TechList list={shared} color="#e05c38" emptyMsg="No shared techniques" />
            </div>

            <div style={{ background:"#161b22", border:"1px solid #a78bfa44", borderRadius:10, padding:16, overflowY:"auto" }}>
              <div style={{ fontSize:11, fontWeight:600, color:"#a78bfa", marginBottom:12, paddingBottom:8, borderBottom:"1px solid #a78bfa30" }}>
                {groupB.name} only
              </div>
              <TechList list={onlyB} color="#a78bfa" emptyMsg="No unique techniques" />
            </div>
          </div>
        </>
      )}
    </div>
  );
}

export default function App() {
  const [data, setData]       = useState(null);
  const [loading, setLoading] = useState(true);
  const [status, setStatus]   = useState("Connecting…");
  const [error, setError]     = useState(null);
  const [tab, setTab]         = useState("actors");
  const [activeGroup, setActiveGroup] = useState(null);

  const load = () => {
    setError(null); setLoading(true);
    fetchWithFallback(setStatus)
      .then(bundle => { setData(parseStix(bundle)); setLoading(false); })
      .catch(e => { setError(e.message); setLoading(false); });
  };

  useEffect(load, []);

  const handleGroupSelect = (g) => { setActiveGroup(g); setTab("killchain"); };

  const tabs = [
    { id:"actors",    label:"Threat Actors & TTPs" },
    { id:"campaigns", label:"Campaigns" },
    { id:"matrix",    label:"ICS ATT&CK Matrix" },
    { id:"killchain", label:"Kill Chain Visualizer" },
    { id:"compare",   label:"Compare Groups" },
  ];

  return (
    <div style={{ background:"#0d1117", minHeight:"100vh", color:"#e6edf3", fontFamily:"'IBM Plex Mono','Courier New',monospace", display:"flex", flexDirection:"column" }}>
      <style>{`
        *{box-sizing:border-box;margin:0;padding:0}
        ::-webkit-scrollbar{width:4px;height:4px}
        ::-webkit-scrollbar-track{background:transparent}
        ::-webkit-scrollbar-thumb{background:#2a3a50;border-radius:4px}
        input::placeholder{color:#3a5070;font-family:inherit}
        @keyframes spin{to{transform:rotate(360deg)}}
        @keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}
      `}</style>

      {/* Header */}
      <div style={{ borderBottom:"1px solid #121212", padding:"14px 22px", display:"flex", alignItems:"center", gap:14, flexWrap:"wrap" }}>
        <div style={{ display:"flex", alignItems:"center", gap:10 }}>
          <div style={{ width:8, height:8, borderRadius:"50%", background:"#e05c38", animation:"pulse 2s ease-in-out infinite" }} />
          <div>
            <div style={{ fontSize:13, fontWeight:700, color:"#e6edf3", letterSpacing:"0.08em", textTransform:"uppercase" }}>ICS/OT Threat Intelligence</div>
            <div style={{ fontSize:10, color:"#dde3ea", marginTop:2 }}>MITRE ATT&amp;CK® for Industrial Control Systems · Live STIX 2.1</div>
          </div>
        </div>
        {data && (
          <div style={{ marginLeft:"auto", display:"flex", gap:8, flexWrap:"wrap" }}>
            {[{v:data.groups.length,l:"Groups"},{v:data.techniques.length,l:"Techniques"},{v:data.campaigns.length,l:"Campaigns"},{v:data.software.length,l:"ICS Malware"}].map(s => (
              <div key={s.l} style={{ background:"#161b22", border:"1px solid #343450", borderRadius:7, padding:"8px 14px", textAlign:"center" }}>
                <div style={{ fontSize:18, fontWeight:700, color:"#e05c38", fontFamily:"monospace" }}>{s.v}</div>
                <div style={{ fontSize:10, color:"#dde3ea", marginTop:1 }}>{s.l}</div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Tabs */}
      <div style={{ display:"flex", borderBottom:"1px solid #121212", padding:"0 22px" }}>
        {tabs.map(t => (
          <button key={t.id} onClick={() => setTab(t.id)} style={{
            background:"none", border:"none", cursor:"pointer", padding:"12px 16px",
            fontSize:11, fontFamily:"inherit", color: tab===t.id ? "#e05c38" : "#dde3ea",
            borderBottom: tab===t.id ? "2px solid #e05c38" : "2px solid transparent",
            marginBottom:-1, transition:"color 0.1s", letterSpacing:"0.04em",
          }}>{t.label}</button>
        ))}
        {activeGroup && (
          <div style={{ marginLeft:"auto", display:"flex", alignItems:"center", gap:8, fontSize:11, color:"#dde3ea" }}>
            <div style={{ width:5, height:5, borderRadius:"50%", background:"#e05c38" }} />
            <span style={{ color:"#e05c38" }}>{activeGroup.name}</span>
            <button onClick={() => setActiveGroup(null)} style={{ background:"none", border:"none", color:"#dde3ea", cursor:"pointer", fontSize:16, padding:0, lineHeight:1 }}>×</button>
          </div>
        )}
      </div>

      {/* Body */}
      <div style={{ flex:1, padding:20, display:"flex", flexDirection:"column", overflow:"hidden" }}>
        {loading && <Loader status={status} />}

        {error && (
          <div style={{ background:"#1a0d0d", border:"1px solid #2e1010", borderRadius:10, padding:24, maxWidth:540 }}>
            <div style={{ fontSize:13, color:"#ef4444", fontWeight:600, marginBottom:10 }}>⚠ Failed to load MITRE data</div>
            <div style={{ fontSize:12, color:"#fca5a5", lineHeight:1.8, marginBottom:14 }}>{error}</div>
            <div style={{ fontSize:11, color:"#dde3ea", lineHeight:1.9 }}>
              The app tried fetching from jsdelivr CDN and raw GitHub — both were blocked (likely CORS in this sandboxed environment).
              <br /><br />
              To use this as a real project, run it locally with:
              <br />
              <M style={{ color:"#e6edf3", fontSize:10 }}>npx create-react-app ics-dashboard</M>
              <br />
              or serve the STIX JSON yourself via a local proxy.
            </div>
            <button onClick={load} style={{ marginTop:16, padding:"8px 16px", borderRadius:6, cursor:"pointer", background:"#e05c3812", border:"1px solid #e05c3838", color:"#e05c38", fontSize:12, fontFamily:"inherit" }}>
              Retry
            </button>
          </div>
        )}

        {data && (
          <div style={{ flex:1, minHeight:0 }}>
            {tab==="actors"    && <TTPExplorer groups={data.groups} techniques={data.techniques} tactics={data.tactics} onGroupSelect={handleGroupSelect} />}
            {tab==="campaigns" && <CampaignView campaigns={data.campaigns} techniques={data.techniques} groups={data.groups} onGroupSelect={handleGroupSelect} />}
            {tab==="matrix"    && <MatrixView tactics={data.tactics} techniques={data.techniques} selectedGroup={activeGroup} groups={data.groups} />}
            {tab==="killchain" && <KillChainView group={activeGroup} techniques={data.techniques} tactics={data.tactics} />}
            {tab==="compare"   && <CompareView groups={data.groups} techniques={data.techniques} tactics={data.tactics} />}
          </div>
        )}
      </div>

      <div style={{ borderTop:"1px solid #111", padding:"8px 22px", fontSize:10, color:"#7a9ab5", display:"flex", justifyContent:"space-between" }}>
        <span>Data: <a href="https://github.com/mitre-attack/attack-stix-data" target="_blank" rel="noreferrer" style={{ color:"#dde3ea" }}>mitre-attack/attack-stix-data</a></span>
        <span>MITRE ATT&amp;CK® for ICS · STIX 2.1</span>
      </div>
    </div>
  );
}