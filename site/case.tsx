import React, { useState } from "react";
import { createRoot } from "react-dom/client";
type Evidence = {
  id: string;
  time: string;
  host: string;
  account: string | null;
  kind: string;
  source: string;
  image?: string | null;
};
declare const SOC: { analyze: (key: string) => { rows: Evidence[] } };
const fixtures = SOC.analyze("reference").rows.filter((r) => /^W0[1-4]$/.test(r.id));
function Case() {
  const [rows, setRows] = useState(fixtures),
    [pos, select] = useState(3),
    [pins, pin] = useState<string[]>([]),
    [answer, ask] = useState(""),
    [note, write] = useState(""),
    [verdict, decide] = useState(""),
    [msg, report] = useState(""),
    [source, mode] = useState("Practice • Sign-in review");
  const event = rows[pos],
    chosen = rows.filter((x) => pins.includes(x.id));
  function reset(next: Evidence[], title: string) {
    setRows(next);
    select(next.length - 1);
    mode(title);
    pin([]);
    ask("");
    write("");
    decide("");
    report("");
  }
  async function load(f?: File) {
    if (!f) return;
    try {
      if (f.size > 2097152) throw Error();
      const events = (await f.text())
        .trim()
        .split(/\r?\n/)
        .map((line, i) => {
          const x = JSON.parse(line);
          if (!x?.rule?.id || !x.agent?.name || !Number.isFinite(Date.parse(x.timestamp))) throw Error();
          return {
            id: "E" + (i + 1),
            time: new Date(x.timestamp).toISOString(),
            source: "Wazuh " + String(x.rule.id).slice(0, 15),
            host: String(x.agent.name).slice(0, 80),
            kind: String(x.rule.description || "Alert").slice(0, 150),
            account: null,
          };
        });
      if (events.length > 500 || !events.length) throw Error();
      reset(
        events.sort((a, b) => a.time.localeCompare(b.time)),
        "Local • Wazuh alerts",
      );
    } catch {
      report("Choose up to 500 Wazuh JSONL alerts (2 MiB). Include timestamp, agent.name and rule.id.");
    }
  }
  const label = (r: Evidence) =>
    r.kind === "auth_success"
      ? "Sign-in succeeded"
      : r.kind === "auth_failure"
        ? "Sign-in failed"
        : r.kind;
  const active = pins.includes(event.id),
    practice = rows === fixtures;
  const feedback = !chosen.length
    ? "Pin an event to cite it in your handoff."
    : practice &&
        (!chosen.some((x) => x.kind === "auth_failure") ||
          !chosen.some((x) => x.kind === "auth_success"))
      ? "Pin both a failure and the success to show what changed."
      : !answer
        ? "Record a verification step."
        : !verdict || note.trim().length < 12
          ? "Choose a decision and explain it in at least 12 characters."
          : practice && verdict === "Close"
            ? "The owner has not confirmed the session. Keep investigating or escalate with context."
            : "";
  function save() {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(
      new Blob([
        JSON.stringify(
          { source, decision: verdict, verification: answer, summary: note, evidence: chosen },
          null,
          2,
        ),
      ]),
    );
    a.download = "incident-handoff.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    report("Handoff prepared. Review the cited records with the next analyst.");
  }
  return (
    <main>
      <aside>
        <small>{source}</small>
        <h1>Timeline</h1>
        <p>{rows.length} events · UTC</p>
        <div className="rail">
          {rows.map((r, i) => (
            <button key={r.id} aria-pressed={i === pos} onClick={() => select(i)}>
              <small>
                {r.time.slice(11, 19)} · {r.id} {pins.includes(r.id) ? "• pinned" : ""}
              </small>
              <br />
              {label(r)}
            </button>
          ))}
        </div>
        <details>
          <summary>Open Wazuh alerts</summary>Sanitized JSONL only. Files stay in this tab.
          <input type="file" onChange={(e) => load(e.target.files?.[0])} />
          <button onClick={() => reset(fixtures, "Practice • Sign-in review")}>Restore exercise</button>
        </details>
      </aside>
      <section>
        <small>Evidence / {event.id}</small>
        <h2>{label(event)}</h2>
        <dl>
          {[
            ["Account", event.account || "Unknown"],
            ["Host", event.host],
            ["Source", event.source],
          ].map(([k, v]) => (
            <div key={k}>
              <dt>{k}</dt>
              <dd>{v}</dd>
            </div>
          ))}
        </dl>
        <button
          className="primary"
          onClick={() => {
            pin(active ? pins.filter((id) => id !== event.id) : [...pins, event.id]);
            report("");
          }}
        >
          {active ? "Remove pin" : "+ Pin event"}
        </button>
        <h3>What would you verify?</h3>
        <div className="row">
          {["Ask the owner", "Check device history"].map((q, i) => (
            <button
              key={q}
              aria-pressed={answer.startsWith(q)}
              onClick={() =>
                ask(
                  q +
                    (practice
                      ? i
                        ? " • This device appears in earlier records. That alone cannot identify who signed in."
                        : " • The owner has not replied. Avoid assuming a compromise."
                      : " • Follow up through an independent channel."),
                )
              }
            >
              {q}
            </button>
          ))}
        </div>
        <p>{answer}</p>
        <h3>Shift handoff · {pins.length} pinned</h3>
        <div className="row">
          {chosen.map((r) => (
            <button key={r.id} onClick={() => select(rows.indexOf(r))}>
              {r.id} ↗
            </button>
          ))}
        </div>
        <label>
          Assessment
          <textarea
            value={note}
            placeholder="Describe the evidence and what remains unknown."
            onChange={(e) => write(e.target.value)}
          />
        </label>
        <div className="row">
          <select aria-label="Decision" value={verdict} onChange={(e) => decide(e.target.value)}>
            <option value="">Decision</option>
            <option>Investigate</option>
            <option>Escalate</option>
            <option>Close</option>
          </select>
          <button className="primary" disabled={!!feedback} onClick={save}>
            Export handoff ↓
          </button>
        </div>
        <p role="status">
          {feedback || "Evidence attached. Ready for review."} {msg}
        </p>
      </section>
    </main>
  );
}
createRoot(document.getElementById("root")!).render(<Case />);
