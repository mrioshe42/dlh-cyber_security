#!/usr/bin/env python3

import json, logging, re, sqlite3, sys
from datetime import datetime, timezone

import case_manager as cm
from enrich_ioc import detect_ioc_type, enrich_ioc

AUDIT_LOG, QUEUE_FILE, INVENTORY = "playbook_audit.log", "isolation_queue.json", "privileged_accounts.json"
REQUIRED = ("alert_id", "rule_name", "raw_log")
MITRE = {"T1003.001": "OS Credential Dumping: LSASS Memory",
         "T1550.002": "Use Alternate Authentication Material: Pass the Hash",
         "T1021.002": "Remote Services: SMB/Windows Admin Shares",
         "T1059.001": "Command and Scripting Interpreter: PowerShell"}
log = logging.getLogger("credential_exposure")


def _s(value):
    return value.strip() if isinstance(value, str) else ""


def enrich_source(ip):
    try:
        r = enrich_ioc(ip)
        return {"ioc_value": r["ioc"], "ioc_type": r["type"], "verdict": r["verdict"],
                "score": r["score"], "feed_result": r["feed_result"], "note": r.get("note")}
    except Exception:
        log.exception("enrichment failed for %s; verdict set to INVESTIGATE", ip)
        return {"ioc_value": ip, "ioc_type": detect_ioc_type(ip), "verdict": "INVESTIGATE",
                "score": 30, "feed_result": {}, "note": "enrichment error"}


def describe(ioc):
    fr = ioc["feed_result"]
    if fr.get("in_malicious_feed"):
        return ", ".join([fr.get("category", "")] + fr.get("tags", []))
    return "allowlisted" if fr.get("in_benign_list") else ioc.get("note") or "no feed match"


def privilege(username, inventory):
    """(is_domain_admin, is_server_admin); accepts DOMAIN\\user and user@domain."""
    user = re.split(r"[\\@]", username)[-1].lower()
    return (user in {u.lower() for u in inventory.get("domain_admins", [])},
            user in {u.lower() for u in inventory.get("server_admins", [])})


def decide(verdict, is_da):
    if verdict == "BLOCK":
        return "Critical", "escalated", True, "known malicious source IP"
    if verdict == "INVESTIGATE":
        if is_da:
            return "Critical", "escalated", True, "unverified source IP with Domain Admin account"
        return "High", "open", False, "unverified source IP; manual review"
    if is_da:
        return "High", "escalated", False, "privileged account anomaly even from non-flagged IP"
    return "Medium", "open", False, "no threat-intel hit; non-privileged account; manual review"


def load_queue():
    try:
        with open(QUEUE_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return []


def run(path):
    with open(path, encoding="utf-8") as fh:
        alert = json.load(fh)
    raw = alert.get("raw_log")
    if any(f not in alert for f in REQUIRED) or not isinstance(raw, dict) or not _s(raw.get("host")):
        raise ValueError("missing required fields (alert_id, rule_name, raw_log, raw_log.host)")
    with open(INVENTORY, encoding="utf-8") as fh:
        inventory = json.load(fh)

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    host, user, ip = _s(raw["host"]), _s(raw.get("username")), _s(raw.get("source_ip"))
    tech = _s(raw.get("mitre_technique")) or "N/A"
    tech_name = MITRE.get(tech, tech)
    if not user:
        log.warning("raw_log.username missing; treated as non-privileged")

    if ip:
        ioc = enrich_source(ip)
        verdict, score, desc = ioc["verdict"], ioc["score"], describe(ioc)
        iocs = [{k: ioc[k] for k in ("ioc_value", "ioc_type", "verdict", "score")}]
    else:
        log.warning("raw_log.source_ip missing; verdict set to INVESTIGATE")
        verdict, score, desc, iocs = "INVESTIGATE", 30, "no source IP in alert", []

    is_da, is_sa = privilege(user, inventory) if user else (False, False)
    role = "Domain Admin" if is_da else "Server Admin" if is_sa else "non-privileged"
    severity, status, queued, reason = decide(verdict, is_da)
    queue = load_queue() if queued else []  # fail before any write if the queue is corrupt

    case_id = cm.create_case(
        alert["alert_id"], severity, f"Credential exposure: {tech_name} on {host}",
        f"Rule {alert['rule_name']}; user {user or 'unknown'}; source {ip or 'unknown'}.", iocs)
    if status == "escalated":
        cm.update_case_status(case_id, "escalated")
    cm.add_case_note(case_id, (
        f"Enrichment: source IP {ip or 'missing'} verdict {verdict} score {score} ({desc}). "
        f"Account {user or 'unknown'}: Domain Admin={is_da}, Server Admin={is_sa}. "
        f"MITRE {tech} {tech_name}. Host {host}. Reasoning: {reason}; "
        f"isolation {'queued for analyst authorization' if queued else 'not queued'}."))

    if queued:
        queue.append({
            "queued_at": ts, "host": host, "alert_id": alert["alert_id"], "case_id": case_id,
            "reason": f"{tech_name} from {'known C2 IP' if verdict == 'BLOCK' else 'IP'} "
                      f"{ip} by {role} {user}",
            "action_required": "Analyst must authorize isolation via EDR console before execution",
            "status": "pending_authorization"})
        with open(QUEUE_FILE, "w", encoding="utf-8") as fh:
            json.dump(queue, fh, indent=2)
            fh.write("\n")

    with open(AUDIT_LOG, "a", encoding="utf-8") as fh:
        fh.write(f"{ts} | CREDENTIAL_EXPOSURE | {alert['alert_id']} | Host:{host} | "
                 f"User:{user or 'unknown'} | IPVerdict:{verdict} | Privilege:{role} | "
                 f"Case:{case_id} | Severity:{severity} | "
                 f"IsolationQueued:{'yes' if queued else 'no'}\n")

    action = ("Host written to isolation_queue.json for analyst authorization" if queued
              else f"no isolation queued; case {status}")
    print("\n".join([
        f"[{ts}] CREDENTIAL EXPOSURE PLAYBOOK",
        f"Alert      : {alert['alert_id']}",
        f"Host       : {host}",
        f"User       : {user or 'unknown'}  Privilege: {role}",
        f"Source IP  : {ip or 'missing'}  Verdict: {verdict}  Score: {score}",
        f"MITRE      : {tech} {tech_name}",
        f"Case       : {case_id}  Severity: {severity}  Status: {status}",
        f"Action     : {action}"]))


def main(argv):
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    if len(argv) != 2:
        print("usage: playbook_credential_exposure.py ALERT.json", file=sys.stderr)
        return 1
    try:
        run(argv[1])
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        log.error("unrecoverable: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
