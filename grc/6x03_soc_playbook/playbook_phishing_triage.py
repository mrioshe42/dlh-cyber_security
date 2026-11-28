#!/usr/bin/env python3

import json, logging, sqlite3, sys
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlsplit

import case_manager as cm
from enrich_ioc import detect_ioc_type, enrich_ioc

AUDIT_LOG = "playbook_audit.log"
REQUIRED = ("alert_id", "rule_name", "raw_log")
OUTCOMES = {"ESCALATE": ("Critical", "escalated", None),
            "REVIEW": ("High", "open", None),
            "CLOSE": ("Low", "closed", "no_indicators_of_compromise")}
ACTIONS = {"ESCALATE": "case escalated; on-call notification not sent (no notifier configured)",
           "REVIEW": "case queued for manual review",
           "CLOSE": "case closed automatically"}
log = logging.getLogger("phishing_triage")


def _s(value):
    return value.strip() if isinstance(value, str) else ""


def extract_candidates(raw):
    cands = []
    if _s(raw.get("from_ip")):
        cands.append(_s(raw["from_ip"]))
    else:
        log.warning("raw_log.from_ip missing; sender IP skipped")
    domain = _s(raw.get("from")).partition("@")[2]
    if domain:
        cands.append(domain)
    else:
        log.warning("raw_log.from missing or has no domain; sender domain skipped")
    for url in raw.get("body_urls") or []:
        try:
            host = urlsplit(_s(url)).hostname
        except ValueError:
            host = None
        if host:
            cands.append(host)
        else:
            log.warning("malformed URL in body_urls, skipped: %r", url)
    return cands


def enrich_all(cands):
    iocs, dups, seen = [], [], set()
    for value in cands:
        key = value.lower().rstrip(".")
        if key in seen:
            dups.append(value)
            continue
        seen.add(key)
        try:
            r = enrich_ioc(value)
            iocs.append({"ioc_value": r["ioc"], "ioc_type": r["type"], "verdict": r["verdict"],
                         "score": r["score"], "feed_result": r["feed_result"], "note": r.get("note")})
        except Exception:
            log.exception("enrichment failed for %s; verdict set to INVESTIGATE", value)
            iocs.append({"ioc_value": value, "ioc_type": detect_ioc_type(value),
                         "verdict": "INVESTIGATE", "score": 30, "feed_result": {},
                         "note": "enrichment error"})
    return iocs, dups


def decide(iocs):
    verdicts = {i["verdict"] for i in iocs}
    verdict = ("ESCALATE" if "BLOCK" in verdicts
               else "REVIEW" if "INVESTIGATE" in verdicts or not iocs else "CLOSE")
    return (verdict, *OUTCOMES[verdict])


def _describe(ioc):
    fr = ioc["feed_result"]
    if fr.get("in_malicious_feed"):
        return ", ".join([fr.get("category", "")] + fr.get("tags", []))
    if fr.get("in_benign_list"):
        return "allowlisted"
    return ioc.get("note") or "no feed match"


def run(path):
    with open(path, encoding="utf-8") as fh:
        alert = json.load(fh)
    missing = [f for f in REQUIRED if f not in alert]
    if missing or not isinstance(alert["raw_log"], dict):
        raise ValueError(f"missing required fields: {missing or 'raw_log must be an object'}")

    raw, ts = alert["raw_log"], datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cands = extract_candidates(raw)
    iocs, dups = enrich_all(cands)
    verdict, severity, status, resolution = decide(iocs)

    case_id = cm.create_case(
        alert["alert_id"], severity,
        f"Phishing: {_s(raw.get('subject')) or alert['rule_name']}",
        f"Rule {alert['rule_name']}; sender {_s(raw.get('from')) or 'unknown'}.",
        [{k: i[k] for k in ("ioc_value", "ioc_type", "verdict", "score")} for i in iocs])
    if verdict == "ESCALATE":
        cm.update_case_status(case_id, "escalated")
        triggers = ", ".join(f"{i['ioc_value']} ({i['verdict']}/{i['score']})"
                             for i in iocs if i["verdict"] == "BLOCK")
        cm.add_case_note(case_id, f"Playbook verdict: ESCALATE. Triggering IOCs: {triggers}")
    elif verdict == "CLOSE":
        cm.close_case(case_id, resolution)

    c = Counter(i["verdict"] for i in iocs)
    with open(AUDIT_LOG, "a", encoding="utf-8") as fh:
        fh.write(f"{ts} | PHISHING_TRIAGE | {alert['alert_id']} | IOCs:{len(iocs)} | "
                 f"BLOCK:{c['BLOCK']},INVESTIGATE:{c['INVESTIGATE']},ALLOW:{c['ALLOW']} | "
                 f"Verdict:{verdict} | Case:{case_id} | Severity:{severity}\n")

    lines = [f"[{ts}] PHISHING TRIAGE PLAYBOOK",
             f"Alert      : {alert['alert_id']}",
             f"Rule       : {alert['rule_name']}",
             f"IOCs       : {len(cands)} extracted, {len(iocs)} enriched, {len(dups)} dedup skipped"]
    lines += [f"  {i['ioc_value']:<22} {i['ioc_type']:<7} {i['verdict']:<11} "
              f"score={i['score']:<3} ({_describe(i)})" for i in iocs]
    lines += [f"  {d:<22} [dedup, skipped]" for d in dups]
    lines += [f"Verdict    : {verdict}",
              f"Case       : {case_id}  Severity: {severity}  Status: {status}",
              f"Action     : {ACTIONS[verdict]}"]
    print("\n".join(lines))


def main(argv):
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    if len(argv) != 2:
        print("usage: playbook_phishing_triage.py ALERT.json", file=sys.stderr)
        return 1
    try:
        run(argv[1])
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        log.error("unrecoverable: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
