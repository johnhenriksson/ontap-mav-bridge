#!/usr/bin/env python3
"""ontap-mav-bridge: puts ONTAP multi-admin verification (MAV) requests in front of the approvers, with context.

ONTAP holds protected commands (volume delete, snapshot delete, turning off ransomware protection, ...) until another
admin approves them. ONTAP doesn't send an event when that happens, so approvers only find out if they look. This
bridge polls ONTAP's request list with a READ-ONLY account and, for every new request (or group of requests: a
wildcard `volume snapshot delete -snapshot *` makes one request per snapshot):

  * checks the change ticket named in the request comment (e.g. "CHG 1043") in GLPI: approved, window open,
    the right volume, the requester on the change                                              (optional)
  * asks the Wazuh indexer where the command came from, using ONTAP's forwarded audit log      (optional)
  * posts a card in a Mattermost channel and @mentions the members of the rule's approval group
  * sends a JSON line to syslog (Wazuh) so the SIEM can correlate                              (optional)

When the request is approved, vetoed, executed or withdrawn, it updates the card, writes back to GLPI (a follow-up on
the change, or a security incident when a request without a change is vetoed) and logs to syslog again.

It CANNOT approve anything, by design: approving happens in System Manager or the ONTAP CLI under the approver's own
account. If a chat bot could approve, the bot would be your second admin. The bridge only makes outbound connections.

Configuration: environment variables, see bridge.env.example. Needs Python 3.9+ and `requests`.
https://github.com/johnhenriksson/ontap-mav-bridge   (MIT license; a sample, not a NetApp product)
"""
import datetime as dt, html, json, logging, os, re, shlex, signal, socket, sys, time
from zoneinfo import ZoneInfo

import requests

E = os.environ
log = logging.getLogger("ontap-mav-bridge")


def env(name, default=None, required=False):
    v = E.get(name, default)
    if required and not v: sys.exit(f"missing setting {name}")
    return v


def verify(name):
    """TLS verification for one service: a CA bundle path, 'true' (system CAs) or 'false' (lab only)."""
    v = env(name, "true")
    return False if v.lower() == "false" else True if v.lower() == "true" else v


# ---- settings
ONTAP = "https://" + env("ONTAP_HOST", required=True) + "/api"
ONTAP_AUTH = (env("ONTAP_USER", required=True), env("ONTAP_PASSWORD", required=True))
ONTAP_VERIFY = verify("ONTAP_VERIFY")
SM_URL = env("SM_URL", "https://" + env("ONTAP_HOST") + "/")                    # where approvers review requests

MM_API = env("MM_URL", required=True).rstrip("/") + "/api/v4"
MM_TOKEN = env("MM_BOT_TOKEN", required=True)
MM_CHANNEL = env("MM_CHANNEL_ID", required=True)
MM_VERIFY = verify("MM_VERIFY")
MM_MENTION = [u for u in env("MM_MENTION", "").split(",") if u]          # override: always mention these users

GLPI_URL = (env("GLPI_URL") or "").rstrip("/")
GLPI_VERIFY = verify("GLPI_VERIFY")
GLPI_TZ = ZoneInfo(env("GLPI_TIMEZONE", "UTC"))                          # GLPI stores dates in its own time zone
CHANGE_RE = re.compile(env("CHANGE_PATTERN", r"\bCHG\s*-?\s*(\d+)"), re.I)
GLPI_ACCEPTED = {int(s) for s in env("GLPI_ACCEPTED_STATUSES", "7,11,12").split(",")}   # Accepted, Test, Qualification

WAZUH = (env("WAZUH_INDEXER_URL") or "").rstrip("/")
WAZUH_AUTH = (env("WAZUH_INDEXER_USER", ""), env("WAZUH_INDEXER_PASSWORD", ""))
WAZUH_VERIFY = verify("WAZUH_VERIFY")
WAZUH_RULES = env("WAZUH_AUDIT_RULE_IDS", "100530,100531,100534,100536,100537").split(",")

SYSLOG = env("SYSLOG_TARGET")                                            # host:port, TCP
ADMIN_HOSTS = {h.strip().upper() for h in env("ADMIN_HOSTS", "").split(",") if h.strip()}
HOST_NAMES = dict(p.strip().split("=", 1) for p in env("HOST_NAMES", "").split(",") if "=" in p)
STATE_FILE = env("STATE_FILE", "/var/lib/ontap-mav-bridge/state.json")
POLL = float(env("POLL_SECONDS", "5"))
SETTLE = float(env("GROUP_SETTLE_SECONDS", "5"))      # post a card once its group got no new request for this long
GROUP_WINDOW = 120                                     # seconds a group stays open for new requests
INCIDENT_WINDOW = 3600                                 # more vetoed requests from the same account join its incident

MITRE = {"volume delete": "T1485 Data Destruction",
         "volume snapshot delete": "T1490 Inhibit System Recovery",
         "volume snapshot autodelete modify": "T1490 Inhibit System Recovery",
         "security anti-ransomware volume disable": "T1490 Inhibit System Recovery",
         "security anti-ransomware volume pause": "T1490 Inhibit System Recovery",
         "security multi-admin-verify modify": "T1562 Impair Defenses"}
FINAL = ("vetoed", "executed", "expired", "gone")
RED, GREEN, AMBER, GREY = "#D24B4E", "#3DB887", "#F2A33A", "#8A8A8A"


# ---- small helpers
def md(text):
    """Request fields come from whoever typed the command: never let them format the card."""
    return re.sub(r"([\\`*_{}\[\]()<>#+!|~@])", r"\\\1", str(text or ""))


def sam(user):
    return (user or "").split("\\")[-1].lower()


def parse_query(q):
    out = {}
    try: toks = shlex.split(q or "")
    except ValueError: toks = (q or "").split()
    for i, t in enumerate(toks):
        if t.startswith("-") and i + 1 < len(toks) and not toks[i + 1].startswith("-"): out[t[1:]] = toks[i + 1]
    return out


def ontap(path, **params):
    r = requests.get(ONTAP + path, params=params, auth=ONTAP_AUTH, verify=ONTAP_VERIFY, timeout=20)
    r.raise_for_status(); return r.json()


def mm(method, path, body=None):
    r = requests.request(method, MM_API + path, json=body, headers={"Authorization": "Bearer " + MM_TOKEN},
                         verify=MM_VERIFY, timeout=20)
    r.raise_for_status(); return r.json() if r.text else {}


def syslog(event):
    if not SYSLOG: return
    host, port = SYSLOG.rsplit(":", 1)
    line = f"<134>{dt.datetime.now().strftime('%b %e %H:%M:%S')} {socket.gethostname()} mav-bridge: {json.dumps(event)}\n"
    try:
        with socket.create_connection((host, int(port)), timeout=5) as s: s.sendall(line.encode())
    except OSError as e:
        log.warning("syslog: %s", e)


class Glpi:
    """GLPI legacy REST API (apirest.php) with an app token and the bridge user's API token."""
    def __init__(self):
        self.h = {"App-Token": env("GLPI_APP_TOKEN", required=True)}
        r = requests.get(GLPI_URL + "/apirest.php/initSession", verify=GLPI_VERIFY, timeout=15,
                         headers={**self.h, "Authorization": "user_token " + env("GLPI_USER_TOKEN", required=True)})
        r.raise_for_status(); self.h["Session-Token"] = r.json()["session_token"]

    def req(self, method, path, **kw):
        r = requests.request(method, GLPI_URL + "/apirest.php/" + path, headers=self.h, verify=GLPI_VERIFY, timeout=15, **kw)
        if r.status_code == 404: return None
        r.raise_for_status(); return r.json() if r.text else None

    def get(self, path): return self.req("GET", path)
    def add(self, _type, **fields): return self.req("POST", _type, json={"input": fields})["id"]   # fields may include "itemtype"
    def close(self): self.req("GET", "killSession")

    def user(self, uid):
        u = self.get(f"User/{uid}") or {}
        return u.get("name", "").lower(), f"{u.get('firstname') or ''} {u.get('realname') or ''}".strip() or u.get("name", "")


# ---- context for a request
_people = {}


def person(user):
    """(display name, position) for an ONTAP user name like CORP\\a.berg, from the Mattermost user with that name."""
    key = sam(user)
    if key not in _people:
        try:
            u = mm("GET", "/users/username/" + key)
            _people[key] = (f"{u.get('first_name', '')} {u.get('last_name', '')}".strip() or key, u.get("position", ""))
        except requests.RequestException:
            _people[key] = (user, "")
    return _people[key]


def approvers_for(op):
    """Mattermost usernames to mention: the members of the approval groups that cover this operation."""
    if MM_MENTION: return MM_MENTION
    try:
        groups = []
        for r in ontap("/security/multi-admin-verify/rules", operation=op, fields="approval_groups")["records"]:
            groups += [g["name"] for g in r.get("approval_groups") or []]
        if not groups:
            groups = ontap("/security/multi-admin-verify", fields="approval_groups").get("approval_groups") or []
        names = set()
        for g in groups:
            for rec in ontap("/security/multi-admin-verify/approval-groups", name=g, fields="approvers")["records"]:
                names |= {sam(a) for a in rec.get("approvers") or []}
        return sorted(names)
    except requests.RequestException as e:
        log.warning("approval groups: %s", e); return []


def source_host(req):
    """Find the ONTAP audit line behind this request in the Wazuh indexer: (address, host name)."""
    if not WAZUH: return None, None
    t = dt.datetime.fromisoformat(req["create_time"]); op = req["operation"]
    q = {"size": 1, "sort": [{"timestamp": "desc"}], "query": {"bool": {
        "must": [{"terms": {"rule.id": WAZUH_RULES}},
                 {"term": {"data.ontap.user": {"value": req["user_requested"], "case_insensitive": True}}}],
        "should": [{"prefix": {"data.ontap.command": op}}, {"wildcard": {"data.ontap.command": f'*"{op}"*'}}],
        "minimum_should_match": 1,
        "filter": [{"range": {"timestamp": {"gte": (t - dt.timedelta(seconds=90)).isoformat(),
                                            "lte": (t + dt.timedelta(seconds=30)).isoformat()}}}]}}}
    for _ in range(20):                       # the audit line reaches the indexer a few seconds after the command
        try:
            r = requests.post(WAZUH + "/wazuh-alerts-*/_search", json=q, auth=WAZUH_AUTH, verify=WAZUH_VERIFY, timeout=10)
            r.raise_for_status(); hits = r.json()["hits"]["hits"]
            if hits:
                ip = hits[0]["_source"].get("data", {}).get("srcip")
                return ip, HOST_NAMES.get(ip) or reverse(ip) or ip
        except (requests.RequestException, ValueError, KeyError) as e:
            log.warning("wazuh lookup: %s", e)
        time.sleep(1.5)
    return None, None


def reverse(ip):
    try: return socket.gethostbyaddr(ip)[0].split(".")[0].upper()
    except (OSError, TypeError): return None


def volume_facts(q):
    if not q.get("volume"): return None
    try:
        v = ontap("/storage/volumes", name=q["volume"], fields="uuid,anti_ransomware.state",
                  **{"svm.name": q.get("vserver", "*")})["records"]
        if not v: return None
        snaps = ontap(f"/storage/volumes/{v[0]['uuid']}/snapshots")["num_records"]
        return {"snapshots": snaps, "arp": v[0].get("anti_ransomware", {}).get("state", "unknown")}
    except requests.RequestException as e:
        log.warning("volume facts: %s", e); return None


def check_change(req, q):
    """(change number or None, [(passed, text), ...])"""
    m = CHANGE_RE.search(req.get("comment") or "")
    if not m: return None, [(False, "No change ticket in the request")]
    cid = int(m.group(1))
    if not GLPI_URL: return cid, [(False, f"CHG {cid} named, but no ITSM configured to check it")]
    try:
        g = Glpi()
    except requests.RequestException as e:
        log.warning("glpi: %s", e); return cid, [(False, f"Couldn't reach GLPI to check CHG {cid}")]
    try:
        c = g.get(f"Change/{cid}")
        if not c: return cid, [(False, f"CHG {cid} not found in GLPI")]
        checks = []
        approvers = [g.user(v["items_id_target"])[1] for v in g.get(f"Change/{cid}/ChangeValidation") or []
                     if v.get("status") == 3 and v.get("itemtype_target") == "User"]
        ok = c.get("global_validation") == 3 and c.get("status") in GLPI_ACCEPTED
        checks.append((ok, f"CHG {cid} is approved" + (f" by {', '.join(approvers)}" if ok and approvers else "")
                       if ok else f"CHG {cid} is not approved"))
        now = dt.datetime.now(GLPI_TZ).replace(tzinfo=None); window = False
        for t in g.get(f"Change/{cid}/ChangeTask") or []:
            if t.get("begin") and t.get("end"):
                window |= dt.datetime.fromisoformat(t["begin"]) <= now <= dt.datetime.fromisoformat(t["end"])
        checks.append((window, "Change window is open" if window else "Outside the change window"))
        if q.get("volume"):
            ok = re.search(r"\b" + re.escape(q["volume"].lower()) + r"\b", (c.get("name", "") + " " + html.unescape(c.get("content", ""))).lower())
            checks.append((bool(ok), f"Change covers volume {q['volume']}" if ok else f"Change doesn't mention volume {q['volume']}"))
        actors = [g.user(a["users_id"])[0] for a in g.get(f"Change/{cid}/Change_User") or [] if a.get("type") in (1, 2)]
        ok = sam(req["user_requested"]) in actors
        checks.append((ok, "Requester is on the change" if ok else "Requester isn't on the change"))
        return cid, checks
    finally:
        g.close()


# ---- cards
def describe(op, qs, vol):
    """Plain words for a group of requests (qs: parsed queries of the members)."""
    q = qs[0]; v = q.get("volume", "?")
    if op == "volume snapshot delete":
        n = len(qs)
        if n > 1 and vol and n >= vol["snapshots"]: return f"Delete ALL {n} snapshots on volume {v}"
        return f"Delete snapshot {q.get('snapshot')} on volume {v}" if n == 1 else f"Delete {n} snapshots on volume {v}"
    return {"volume delete": f"Delete volume {v}",
            "security anti-ransomware volume disable": f"Turn off ransomware protection on volume {v}",
            "security anti-ransomware volume pause": f"Pause ransomware protection on volume {v}",
            "volume snapshot autodelete modify": f"Change snapshot autodelete on volume {v}",
            "security multi-admin-verify modify": "Turn OFF multi-admin verification" if q.get("enabled") == "false"
            else "Change multi-admin verification settings"}.get(op, f"Run {op}")


def render(g, reqs):
    ctx = g["ctx"]; members = [reqs[k]["req"] for k in g["members"]]
    title = md(describe(g["op"], [parse_query(r.get("query")) for r in members], ctx.get("vol")))
    checks = [("✅ " if ok else "❌ ") + md(t) for ok, t in ctx["checks"]]
    if ctx.get("host"):
        good = not ADMIN_HOSTS or ctx["host"].upper() in ADMIN_HOSTS
        checks.append(("✅ " if good else "❌ ") + f"Sent from {md(ctx['host'])}" + ("" if good else " (not an admin jump host)"))
    fields = [{"title": "Requested by", "short": True, "value": md(ctx["who"]) + (f"\n{md(ctx['title'])}" if ctx["title"] else "")},
              {"title": "ONTAP request" + ("s" if len(members) > 1 else ""), "short": True,
               "value": ", ".join("#" + str(r["index"]) for r in members)}]
    if ctx.get("vol"):
        n = ctx["vol"]["snapshots"]
        fields.append({"title": f"Volume {md(ctx['q'].get('volume'))} now", "short": True,
                       "value": f"{n} snapshot{'' if n == 1 else 's'}\nRansomware protection {ctx['vol']['arp']}"})
    if g["op"] in MITRE:
        fields.append({"title": "If this is an attacker", "value": "MITRE ATT&CK " + MITRE[g["op"]], "short": True})
    fields.append({"title": "Checks", "value": "\n".join(checks), "short": False})
    links = []
    if ctx.get("change") and GLPI_URL: links.append(f"[CHG {ctx['change']} in GLPI]({GLPI_URL}/front/change.form.php?id={ctx['change']})")
    if g.get("ticket") and GLPI_URL: links.append(f"[Incident {g['ticket']} in GLPI]({GLPI_URL}/front/ticket.form.php?id={g['ticket']})")
    if SM_URL: links.append(f"[Review in System Manager]({SM_URL})")
    st = g["state"]
    head = {"pending": "Approval needed", "approved": "Approved", "executed": "Done", "vetoed": "Vetoed", "gone": "Withdrawn"}[st]
    color = {"pending": GREEN if g["ok"] else RED, "approved": GREEN, "executed": GREEN, "vetoed": AMBER, "gone": GREY}[st]
    att = {"fallback": f"{head}: {title}", "color": color, "title": f"{head}: {title}", "fields": fields, "text": " · ".join(links),
           "footer": "Approve or veto in System Manager with your own account. This bot can't approve anything."}
    if g.get("outcome"): att["pretext"] = g["outcome"]
    verdict = ("it matches an approved change" if g["ok"] else "no approved change" if not ctx.get("change")
               else "it does not match its change")
    mention = " ".join("@" + u for u in ctx.get("mention", []))
    msg = f"{mention} {md(ctx['who'])} wants to {title[0].lower() + title[1:]}: **{verdict}**.".strip()
    return {"message": msg, "props": {"attachments": [att]}}


# ---- groups of requests
def gkey(req):
    q = parse_query(req.get("query"))
    return "|".join([req["user_requested"], req["operation"], q.get("vserver", ""), q.get("volume", ""), req.get("comment") or ""])


def new_group(req, groups):
    q = parse_query(req.get("query"))
    who, title = person(req["user_requested"])
    cid, checks = check_change(req, q)
    ip, host = source_host(req)
    ctx = {"q": q, "who": who, "title": title, "ip": ip, "host": host, "change": cid, "checks": checks,
           "vol": volume_facts(q), "mention": approvers_for(req["operation"])}
    ok = cid is not None and all(c for c, _ in checks) and (not ADMIN_HOSTS or (host or "").upper() in ADMIN_HOSTS)
    gid = f"g{int(time.time() * 1000)}"
    groups[gid] = g = {"id": gid, "op": req["operation"], "user": req["user_requested"], "key": gkey(req), "created": time.time(),
                       "members": [], "ctx": ctx, "ok": ok, "state": "pending"}
    return g


def group_state(g, reqs):
    states = [reqs[k]["state"] for k in g["members"]]
    if all(s in ("approved", "executed") for s in states): return "executed" if all(s == "executed" for s in states) else "approved"
    if all(s in FINAL for s in states):
        return "vetoed" if "vetoed" in states else "executed" if "executed" in states else "gone"
    return "pending"


def publish(g, reqs):
    g["post"] = mm("POST", "/posts", {"channel_id": MM_CHANNEL, **render(g, reqs)})["id"]
    ctx = g["ctx"]; first = reqs[g["members"][0]]["req"]
    syslog({"event": "request", "index": first["index"], "requests": len(g["members"]), "requester": g["user"],
            "operation": g["op"], "query": first.get("query"), "change": f"CHG {ctx['change']}" if ctx.get("change") else "none",
            "verdict": "matches_change" if g["ok"] else "no_approved_change",
            "srchost": ctx.get("host") or "unknown", "srcip": ctx.get("ip") or ""})
    log.info("card %s: %s x%d by %s from %s: %s", g["id"], g["op"], len(g["members"]), g["user"], ctx.get("host"),
             "matches change" if g["ok"] else "NO approved change")


def finish(g, reqs, state, incidents):
    """The group reached a new state: update the card, write back to GLPI, tell the SIEM."""
    members = [reqs[k]["req"] for k in g["members"]]; ctx = g["ctx"]
    idx = ", ".join("#" + str(r["index"]) for r in members)
    cmd = html.escape(f"{g['op']} {members[0].get('query', '')}")
    if state in ("approved", "executed"):
        by = ", ".join(sorted({person(u)[0] for r in members for u in r.get("approved_users") or []})) or "an approver"
        label = f"Approved by {by}" + (". Done" if state == "executed" else "")
    elif state == "vetoed":
        by = ", ".join(sorted({person(r["user_vetoed"])[0] for r in members if r.get("user_vetoed")})) or "an approver"
        label = f"Vetoed by {by}"
    else:
        by, label = "", "Withdrawn or expired"
    note = ""
    if GLPI_URL and (state == "executed" and ctx.get("change") or state == "vetoed" and not g["ok"]) and state not in g.setdefault("glpi", []):
        try:
            gl = Glpi()
            try:
                if state == "executed":
                    gl.add("ITILFollowup", itemtype="Change", items_id=ctx["change"],
                           content=f"<p>ONTAP ran <code>{cmd}</code> after multi-admin approval.</p>"
                                   f"<p>Requested by {html.escape(ctx['who'])}, approved by {html.escape(by)} (ONTAP request {idx}).</p>")
                    note = f" Logged on CHG {ctx['change']} in GLPI."
                else:
                    body = (f"<p>ONTAP multi-admin request {idx} vetoed by {html.escape(by)}.</p>"
                            f"<p>Command: <code>{cmd}</code><br>Account: {html.escape(g['user'])}<br>"
                            f"Sent from: {html.escape(ctx.get('host') or 'unknown')}<br>Change ticket: "
                            f"{'CHG ' + str(ctx['change']) + ' (did not pass the checks)' if ctx.get('change') else 'none'}</p>")
                    inc = incidents.get(g["user"])
                    if inc and time.time() - inc["t"] < INCIDENT_WINDOW:
                        gl.add("ITILFollowup", itemtype="Ticket", items_id=inc["id"], content=body)
                        g["ticket"] = inc["id"]; note = f" Added to incident {inc['id']}."
                    else:
                        tid = gl.add("Ticket", type=1, urgency=5, impact=4,
                                     name=f"Storage admin account {sam(g['user'])} made destructive requests without a change",
                                     content=body + "<p>Treat the account as compromised until proven otherwise: reset its "
                                                    "password and check where else it was used.</p>")
                        incidents[g["user"]] = {"id": tid, "t": time.time()}
                        g["ticket"] = tid; note = f" Security incident {tid} opened in GLPI."
                g["glpi"].append(state)                   # written once, even if the card update below fails and is retried
            finally:
                gl.close()
        except Exception as e:
            log.warning("glpi write-back: %r", e)
    g["outcome"] = md(label) + "." + note
    mm("PUT", f"/posts/{g['post']}/patch", render(g, reqs))
    syslog({"event": state, "index": members[0]["index"], "requests": len(members), "requester": g["user"], "operation": g["op"],
            "by": by, "change": f"CHG {ctx['change']}" if ctx.get("change") else "none", "incident": str(g.get("ticket", ""))})
    log.info("card %s -> %s: %s.%s", g["id"], state, label, note)


# ---- main loop
def load_state():
    try:
        with open(STATE_FILE) as f: return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(st):
    tmp = STATE_FILE + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f: json.dump(st, f)
    os.replace(tmp, STATE_FILE)


def prune(st):
    """Forget finished groups after a day."""
    old = time.time() - 86400
    for gid in [k for k, g in st["groups"].items() if g["state"] in FINAL + ("approved",) and g["created"] < old]:
        for k in st["groups"][gid]["members"]: st["reqs"].pop(k, None)
        del st["groups"][gid]


def tick(st):
    reqs, groups, incidents = st["reqs"], st["groups"], st["incidents"]
    recs = ontap("/security/multi-admin-verify/requests", fields="*")["records"]
    seen, fresh = set(), {}
    for req in recs:
        key = f"{req['index']}@{req.get('create_time')}"; seen.add(key)       # ONTAP reuses indexes
        if key in reqs: reqs[key].update(req=req, state=req["state"])
        elif req["state"] == "pending" and st.get("primed"): reqs[key] = {"req": req, "state": "pending"}; fresh[key] = req
        elif not st.get("primed"): reqs[key] = {"req": req, "state": req["state"], "old": True}
    st["primed"] = True                       # requests that existed before the first start get no card
    for key, r in reqs.items():
        if key not in seen and r["state"] not in FINAL: r["state"] = "gone"
    for key, req in sorted(fresh.items(), key=lambda kv: kv[1]["index"]):
        g = next((g for g in groups.values() if g["key"] == gkey(req) and g["state"] == "pending" and not g.get("post")
                  and time.time() - g["created"] < GROUP_WINDOW), None) or new_group(req, groups)
        g["members"].append(key); g["last_add"] = time.time()
    for g in groups.values():
        if not g.get("post"):
            if g["members"] and time.time() - g.get("last_add", 0) >= SETTLE: publish(g, reqs)
            continue
        s = group_state(g, reqs)
        if s == "gone" and g["state"] != "pending": s = g["state"]           # ONTAP drops finished requests later
        if s != g["state"]:
            prev, g["state"] = g["state"], s
            try: finish(g, reqs, s, incidents)
            except Exception: g["state"] = prev; raise        # try again on the next poll
    prune(st)


def main():
    logging.basicConfig(level=env("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s", stream=sys.stdout)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    os.makedirs(os.path.dirname(STATE_FILE) or ".", exist_ok=True)
    st = load_state()
    for k in ("reqs", "groups", "incidents"): st.setdefault(k, {})
    if False in (ONTAP_VERIFY, MM_VERIFY, GLPI_VERIFY, WAZUH_VERIFY):
        import urllib3; urllib3.disable_warnings()
        log.warning("TLS certificate checks are OFF for some services (*_VERIFY=false): use this only in a lab")
    log.info("polling %s every %ss; GLPI %s, Wazuh %s, syslog %s", ONTAP, POLL, "on" if GLPI_URL else "off",
             "on" if WAZUH else "off", SYSLOG or "off")
    backoff = POLL
    while True:
        try:
            tick(st); backoff = POLL
        except requests.RequestException as e:
            log.warning("%s", e); backoff = min(backoff * 2, 120)
        except Exception:
            log.exception("unexpected error"); backoff = min(backoff * 2, 120)
        save_state(st)
        time.sleep(backoff)


if __name__ == "__main__":
    main()
