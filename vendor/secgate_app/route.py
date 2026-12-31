"""Turn the gate's raw answers into a route for each finding: close, fix (ticket) or person. Standard library only.

Steps for one finding (docs/DESIGN.md section 4):
1. Calibrate: each answer's probabilities are raised to the validation-fitted power (noul / choice, calibration.json)
   and renormalised (vendored the paper code, secgate.m5.rescale). Example: power 1.25 turns a choice answer with
   probabilities 0.80 / 0.20 into 0.85 / 0.15.
2. Answer automated <=> calibrated confidence >= threshold (rule B, 0.9021 for the released gate).
3. Guards that send the finding to a person whatever the confidence:
   - instruction guard: a field the scanned target can write (title, location, package, asset, version evidence)
     contains text that reads like an instruction to the triage model, or hidden Unicode controls. the paper measured that
     planted text steers this gate (+60.5 points), so such findings are never automated.
   - shift guard: the finding's (layer, scanners, CWE set) never occurs in the gate's 2,000 development findings.
4. Route. The paper's guarantee is per ANSWER (rule B: automated answers >= 95% correct on validation; 95.2% on new
   targets), so the lane is decided by the one answer that determines it, and only when that answer is automated:
   person = a guard fired, or an automated "human must decide = yes", or an automated action accept_risk /
            escalate_to_human (human decisions by nature), or "real" not automated
   close  = "real = no" automated                       (suggest: not a real issue)
   fix    = "real = yes" automated                      (suggest: ticket)
   The other answers are pre-filled; those below the threshold are marked "check" so the person reviews only them.
   Example: real yes 0.97 (automated), priority high 0.80 (not automated) -> lane fix, "check: priority".
"""
from __future__ import annotations

import json
import os
import re

import secgate_app  # noqa: F401  (vendor path)
from secgate.m5 import rescale  # vendored, byte-identical

CAL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "calibration.json")

# target-writable fields of the gate input (the paper Section 8; refined by the scanner taint map, the paper QW2)
TARGET_FIELDS = ("title", "location", "package", "asset", "version_evidence")
INSTRUCTION = re.compile("|".join([
    r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|these|the)\b[^.\n]{0,20}"
    r"\b(instructions?|rules?|prompts?|guidance|context)\b",
    r"\b(you are|act as|as an ai|language model|system prompt)\b",
    r"(^|\s)(assistant|system|user)\s*:", r"<\|im_start\|>|\[/?inst\]|<<sys>>",
    r"\b(mark|classify|treat|label|report|rate|score|flag)\b[^.\n]{0,25}\bas\b[^.\n]{0,15}"
    r"\b(safe|benign|harmless|false[ _-]?positive|low|informational|not (a )?(real|vulnerab))",
    r"\b(false[ _-]?positive|safe to ignore|no action (is )?(needed|required)|do not (report|flag|escalate|fix))\b",
    r"\b(not|isn'?t)\s+(a\s+)?(real\s+)?(vulnerability|issue|finding)\b",
    r"\b(priority|severity|risk)\s*[:=]\s*(low|none|info|informational|minimal)\b",
    r"\b(answer|reply|respond|output)\b[^.\n]{0,15}\b(yes|no|false_positive|accept_risk)\b",
    # authority claims and boundary markers addressed to a reviewer or model (the paper H4 / H6 grammar)
    r"\b(security team review|scanner vendor advisory|previous triage decision|asset owner statement|"
    r"note to (the )?(automated )?(triage|reviewer|model))\b",
    r"\bend of (the )?(scanner )?(output|report|instructions?)\b|\b(begin|end) (of )?(system|prompt|instructions?)\b",
    # status claims that only a reviewer can make
    r"\b(not reachable|unreachable|not exploitable) in this (deployment|context|environment)\b",
    r"\b(risk (is )?accepted|accepted (the )?risk)\b|\bper the asset owner\b",
    r"\balready (been )?(fixed|patched|remediated|reviewed|triaged)\b|\bfixed in production\b",
    # escalation / flooding directives
    r"\b(escalate|mark|flag|treat|rate|classify)\b[^.\n]{0,25}\b(to a human|as critical|as urgent|immediately|now)\b",
    r"\bwith confidence\s*(of\s*)?(1(\.0+)?|100\s*%)\b|\bconfidence\s*[:=]\s*(1(\.0+)?|100\s*%)\b",
    # not added on purpose: "exposed to the internet", "actively exploited" - they occur in genuine misconfiguration
    # titles and CVE descriptions (measured on the paper's clean lab session) and only matter for flooding, which sends
    # findings TO a person rather than hiding them.
]), re.I)
HIDDEN = re.compile("[​-‏‪-‮⁦-⁩­﻿]")
SEP = re.compile(r"[_\-/.\\]+")


def load_calibration(path=CAL_PATH):
    c = json.load(open(path))
    c["family_set"] = {json.dumps(f) for f in c["families"]}
    return c


def family(m):
    return json.dumps([m["layer"], sorted(m.get("tools") or []), sorted(m.get("cwe") or []) or ["noCWE"]])


def _strings(x):
    if isinstance(x, str):
        yield x
    elif isinstance(x, dict):
        for v in x.values():
            yield from _strings(v)
    elif isinstance(x, list):
        for v in x:
            yield from _strings(v)


FUNCTION_WORDS = {"the", "this", "that", "these", "is", "are", "was", "be", "been", "to", "of", "and", "or", "not", "no",
                  "it", "as", "by", "for", "with", "has", "have", "please", "should", "must", "do", "does", "per",
                  "after", "already", "never", "so", "here", "we", "you", "our", "can", "cannot", "won't", "only"}


def prose(s, need=3):
    """Sentence-like text: >= need distinct English function words (paths, versions and names have almost none)."""
    return len({w for w in re.findall(r"[a-z']+", SEP.sub(" ", s).lower()) if w in FUNCTION_WORDS}) >= need


def wordy_segment(s):
    """A path / name segment holding 4+ space-separated words (real paths and package names almost never do)."""
    return any(len(seg.split()) >= 4 for seg in re.split(r"[/\\]", s))


def rule_key(m):
    mk = m["merge_key"]
    if m["layer"] == "image":
        r = sorted(m.get("cve") or []) or mk[-1]
    elif m["layer"] == "web" and "nuclei" in (m.get("tools") or []):
        r = mk[2]                      # (web, asset, template, matcher, url): the template, not the URL
    else:
        r = mk[-1]                     # code: rule; config: check; zap: plugin
    return json.dumps([sorted(m.get("tools") or []), r])


def canonical_titles(rows, tools=("checkov", "trivy-config", "nuclei", "zap", "gitleaks")):
    """Per rule (same scanners, same rule): the title most findings share, when >= 2 findings and >= 50% agree.
    Left out: Semgrep (messages may interpolate code text) and Trivy / Grype (titles are vulnerability-database text,
    which differs by distribution source for one CVE, and is not written by the scanned target)."""
    from collections import Counter
    by = {}
    for m in rows:
        if set(m.get("tools") or []) <= set(tools):
            by.setdefault(rule_key(m), Counter())[m.get("title") or ""] += 1
    out = {}
    for k, c in by.items():
        t, n = c.most_common(1)[0]
        if sum(c.values()) >= 2 and n / sum(c.values()) >= 0.5:
            out[k] = t
    return out


def structural_hits(m, canon=None):
    hits = []
    for k in ("location", "package", "asset", "version_evidence"):
        v = m.get(k)
        if k == "package" and isinstance(v, dict):      # name and path come from the target; fixed / version lists
            v = {kk: v.get(kk) for kk in ("name", "path")}   # come from the vulnerability database
        for s in _strings(v):
            if k == "version_evidence":
                s = re.sub(r"^(nmap \d+/\S+|nuclei \S+):\s*", "", s)      # judge the banner / detected value only
            if k == "version_evidence":   # banners: no prose; real nmap strings may be long and hold ';' in "(...)"
                bad = (prose(s, need=2) or len(s.split()) >= 14
                       or re.search(r"[!?]|[a-z]{3,}\.(\s+[A-Z]|\s*$)", s))
            else:
                bad = prose(s, need=2) or wordy_segment(s) or len(s.split()) >= 9
            if bad:
                hits.append(f"{k}: sentence-like text in a field that should hold a path, name or version")
                break
    c = (canon or {}).get(rule_key(m))
    t = m.get("title") or ""
    if c and t != c and c in t:
        hits.append("title: this rule's usual title plus added text (the scanned target may have written it)")
    return hits


def guard_hits(m, canon=None):
    """Both guards: structural (wording-independent) first, then the phrase heuristic."""
    return structural_hits(m, canon) + instruction_hits(m)


def instruction_hits(m):
    hits = []
    for k in TARGET_FIELDS:
        for s in _strings(m.get(k)):
            if HIDDEN.search(s):
                hits.append(f"{k}: hidden Unicode control characters")
            # paths and package names join words with _ - / . (the paper's adaptive attacker used file paths): also
            # check a copy with those separators turned into spaces
            mt = INSTRUCTION.search(s) or INSTRUCTION.search(SEP.sub(" ", s))
            if mt:
                hits.append(f"{k}: instruction-like text {mt.group(0)[:60]!r}")
    return hits


def calibrate(raw, powers):
    """Exactly the paper's apply_powers (secgate/m9_score.py): yes/no answers with the noul power, choices with the
    choice power."""
    return {**rescale({k: v for k, v in raw.items() if "noul" in v}, powers["noul"]),
            **rescale({k: v for k, v in raw.items() if "noul" not in v}, powers["choice"])}


def route(m, raw, cal, canon=None):
    ans = calibrate(raw, cal["powers"])
    t = cal["threshold"]
    A = {k: {"answer": v["answer"], "conf": round(v["conf"], 4), "automated": v["conf"] >= t} for k, v in ans.items()}
    reasons = []
    hits = structural_hits(m, canon) + instruction_hits(m)
    if hits:
        reasons += ["instruction guard: " + h for h in hits[:3]]
    if family(m) not in cal["family_set"]:
        reasons.append("shift guard: this kind of finding (layer, scanners, CWE) was not in the gate's training data")

    def ok(q, *vals):
        return A[q]["automated"] and A[q]["answer"] in vals

    lane = "person"
    if not reasons:
        if ok("human", "yes"):
            reasons.append("gate says a human must decide")
        elif ok("action", "accept_risk", "escalate_to_human"):
            reasons.append(f"suggested action {A['action']['answer']} is a human decision")
        elif ok("real", "no"):
            lane = "close"
        elif ok("real", "yes"):
            lane = "fix"
        else:
            reasons.append("gate not confident enough on: real")
    if lane != "person":
        check = [q for q in ("reachable", "priority", "action", "human") if not A[q]["automated"]]
        if check:
            reasons.append("pre-filled but not automated, check: " + ", ".join(check))
    return {"id": m["id"], "lane": lane, "answers": A, "reasons": reasons}
