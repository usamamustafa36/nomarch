"use client";

import Link from "next/link";
import { motion, type Variants } from "framer-motion";

const container: Variants = {
  hidden: {},
  show: { transition: { staggerChildren: 0.08, delayChildren: 0.05 } },
};
const rise: Variants = {
  hidden: { opacity: 0, y: 22 },
  show: { opacity: 1, y: 0, transition: { duration: 0.7, ease: [0.22, 1, 0.36, 1] } },
};

const STANDARDS = ["NIST 800-53", "ISO 27001", "ISO 27002", "ISO 27017", "ISO 27701", "+5 more"];

const FEATURES = [
  {
    tag: "01 / GATE",
    title: "Guardrailed generation",
    body: "A four-layer static admission gate — allowlist, read-only enforcement, de-obfuscation, primitive bans — rejects unsafe generated code before it ever touches a host. In-sample, the parse-tree gate rejected 24 of 24 attack scripts and admitted every shipped probe.",
    span: "wide",
  },
  {
    tag: "02 / HEAL",
    title: "Self-healing baselines",
    body: "When a check drifts or breaks, NOMARCH repairs the script with an LLM, re-validates it through the gate, version-bumps, and the agent re-runs — autonomously.",
    span: "tall",
  },
  {
    tag: "03 / ISOLATE",
    title: "True multi-tenant",
    body: "Cryptographically isolated organizations on one deployment. Every org sees only its own fleet, findings, and keys.",
  },
  {
    tag: "04 / SENSE",
    title: "Live Windows agent",
    body: "A lightweight agent runs read-only PowerShell probes on each machine and reports live — online in seconds, offline-aware.",
  },
  {
    tag: "05 / COVER",
    title: "Ten frameworks",
    body: "NIST 800-53 and nine ISO standards out of the box — or author your own custom baseline, control by control.",
  },
  {
    tag: "06 / PROVE",
    title: "Provable safety",
    body: "A formally modeled gate with a per-fixture decision matrix. Every accept / reject is auditable — nothing runs on trust.",
    span: "wide",
  },
];

const STEPS = [
  { n: "1", t: "Enroll", d: "Drop the agent on a Windows PC with your org token. It appears in your fleet in seconds." },
  { n: "2", t: "Assign", d: "Pick a framework — or a subset. NOMARCH generates the hardened checks for it." },
  { n: "3", t: "Heal", d: "Drift is detected, repaired, re-verified, and re-run without an analyst in the loop." },
  { n: "4", t: "Prove", d: "A live, per-machine compliance timeline your auditor can actually read." },
];

export default function Welcome() {
  return (
    <div className="lp">
      <div className="lp-grid-bg" aria-hidden />
      <div className="lp-glow lp-glow-a" aria-hidden />
      <div className="lp-glow lp-glow-b" aria-hidden />

      {/* NAV */}
      <motion.header
        className="lp-nav"
        initial={{ opacity: 0, y: -16 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.6, ease: [0.22, 1, 0.36, 1] }}
      >
        <div className="lp-brand">
          <span className="lp-mark">◈</span>
          <span className="lp-word">NOMARCH</span>
        </div>
        <nav className="lp-nav-links">
          <a href="#capabilities">Capabilities</a>
          <a href="#flow">How it works</a>
          <Link href="/login" className="lp-nav-signin">Sign in</Link>
          <Link href="/signup" className="lp-btn lp-btn-primary">Start free →</Link>
        </nav>
      </motion.header>

      {/* HERO */}
      <motion.section className="lp-hero" variants={container} initial="hidden" animate="show">
        <motion.span className="lp-eyebrow" variants={rise}>
          <span className="lp-pulse" /> GUARDRAILED COMPLIANCE-AS-CODE
        </motion.span>
        <motion.h1 className="lp-h1" variants={rise}>
          Windows compliance<br />
          that <span className="lp-grad">guards itself.</span>
        </motion.h1>
        <motion.p className="lp-sub" variants={rise}>
          NOMARCH generates hardened PowerShell checks with a guardrailed LLM, verifies every
          line through a static safety gate, and auto-heals configuration drift across your
          entire fleet — no analyst required.
        </motion.p>
        <motion.div className="lp-cta-row" variants={rise}>
          <Link href="/signup" className="lp-btn lp-btn-primary lp-btn-lg">Deploy your fleet →</Link>
          <a href="#flow" className="lp-btn lp-btn-ghost lp-btn-lg">See how it works</a>
        </motion.div>
        <motion.div className="lp-trust" variants={rise}>
          {STANDARDS.map((s) => (
            <span key={s} className="lp-chip">{s}</span>
          ))}
        </motion.div>

        {/* terminal motif */}
        <motion.div
          className="lp-terminal"
          variants={rise}
          whileHover={{ y: -4 }}
          transition={{ type: "spring", stiffness: 260, damping: 22 }}
        >
          <div className="lp-term-bar">
            <span className="lp-dot r" /><span className="lp-dot y" /><span className="lp-dot g" />
            <span className="lp-term-title">nomarch — fleet scan</span>
          </div>
          <pre className="lp-term-body">
{`nomarch ▸ scan --standard NIST-800-53 --fleet all

✓ nist_firewall_enabled ............... PASS
✓ nist_defender_antivirus ............. PASS
✗ nist_local_password_policy .......... DRIFT
  ↳ repairing script with guarded LLM…
  ↳ static gate: 4/4 layers PASS
  ↳ redeployed v1.0.1 → agent re-run
✓ nist_local_password_policy .......... PASS

fleet compliance ▸ `}<span className="lp-term-hi">98.6%</span>{`  ·  drift ▸ 0`}
          </pre>
        </motion.div>
      </motion.section>

      {/* STATS */}
      <motion.section
        className="lp-stats"
        variants={container}
        initial="hidden"
        whileInView="show"
        viewport={{ once: true, margin: "-80px" }}
      >
        {[
          ["10", "frameworks"],
          ["229", "hardened checks"],
          ["24/24", "in-sample attacks rejected"],
          ["0", "unsafe scripts shipped"],
        ].map(([v, l]) => (
          <motion.div key={l} className="lp-stat" variants={rise}>
            <span className="lp-stat-v">{v}</span>
            <span className="lp-stat-l">{l}</span>
          </motion.div>
        ))}
      </motion.section>

      {/* CAPABILITIES BENTO */}
      <section id="capabilities" className="lp-section">
        <motion.div
          className="lp-sec-head"
          variants={container}
          initial="hidden"
          whileInView="show"
          viewport={{ once: true, margin: "-80px" }}
        >
          <motion.span className="lp-sec-eyebrow" variants={rise}>CAPABILITIES</motion.span>
          <motion.h2 className="lp-h2" variants={rise}>
            A security gate, not a suggestion box.
          </motion.h2>
        </motion.div>

        <motion.div
          className="lp-bento"
          variants={container}
          initial="hidden"
          whileInView="show"
          viewport={{ once: true, margin: "-60px" }}
        >
          {FEATURES.map((f) => (
            <motion.article
              key={f.tag}
              className={`lp-cell ${f.span === "wide" ? "lp-cell-wide" : ""} ${f.span === "tall" ? "lp-cell-tall" : ""}`}
              variants={rise}
              whileHover={{ y: -6 }}
              transition={{ type: "spring", stiffness: 280, damping: 20 }}
            >
              <span className="lp-cell-tag">{f.tag}</span>
              <h3 className="lp-cell-title">{f.title}</h3>
              <p className="lp-cell-body">{f.body}</p>
            </motion.article>
          ))}
        </motion.div>
      </section>

      {/* FLOW */}
      <section id="flow" className="lp-section">
        <motion.div
          className="lp-sec-head"
          variants={container}
          initial="hidden"
          whileInView="show"
          viewport={{ once: true, margin: "-80px" }}
        >
          <motion.span className="lp-sec-eyebrow" variants={rise}>THE LOOP</motion.span>
          <motion.h2 className="lp-h2" variants={rise}>From audit to auto-remediation, in one pass.</motion.h2>
        </motion.div>
        <motion.ol
          className="lp-flow"
          variants={container}
          initial="hidden"
          whileInView="show"
          viewport={{ once: true, margin: "-60px" }}
        >
          {STEPS.map((s) => (
            <motion.li key={s.n} className="lp-step" variants={rise} whileHover={{ y: -4 }}>
              <span className="lp-step-n">{s.n}</span>
              <h4 className="lp-step-t">{s.t}</h4>
              <p className="lp-step-d">{s.d}</p>
            </motion.li>
          ))}
        </motion.ol>
      </section>

      {/* CTA */}
      <motion.section
        className="lp-cta-band"
        initial={{ opacity: 0, scale: 0.97 }}
        whileInView={{ opacity: 1, scale: 1 }}
        viewport={{ once: true, margin: "-80px" }}
        transition={{ duration: 0.7, ease: [0.22, 1, 0.36, 1] }}
      >
        <div className="lp-cta-inner">
          <span className="lp-eyebrow"><span className="lp-pulse" /> ZERO DRIFT, BY DESIGN</span>
          <h2 className="lp-h2">Bring your Windows fleet to zero drift.</h2>
          <p className="lp-sub lp-center">
            Spin up your organization in under a minute. Enroll a machine. Watch it harden itself.
          </p>
          <div className="lp-cta-row lp-center-row">
            <Link href="/signup" className="lp-btn lp-btn-primary lp-btn-lg">Create your organization →</Link>
            <Link href="/login" className="lp-btn lp-btn-ghost lp-btn-lg">Sign in</Link>
          </div>
        </div>
      </motion.section>

      <footer className="lp-footer">
        <div className="lp-brand"><span className="lp-mark">◈</span><span className="lp-word">NOMARCH</span></div>
        <span className="lp-foot-tag">Every check hardened. Every drift healed.</span>
        <span className="lp-foot-copy">© 2026 NOMARCH · Guardrailed Compliance-as-Code</span>
      </footer>
    </div>
  );
}
