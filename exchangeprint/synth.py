"""Synthetic Exchange Online tenant, shaped exactly like `o365:reporting:messagetrace` events.

Every line of ``baseline.jsonl`` and ``live.jsonl`` is one recipient row with the keys of the
user's sample (tests/fixtures/sample.json). ``contoso.com`` has about 300 mailboxes that write to
each other, to partners and to customers in working hours; around them run newsletters, notifiers,
scheduled reports, distribution lists (an ``Expanded`` row, then one row per member), one-off new
senders, bounces, forwarded (SRS) mail and spam that the filter stops. About one row in a hundred
arrives first as ``Pending``, and a few arrive twice, as overlapping API windows produce.

Addresses are documentation or benchmarking ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
198.18.0.0/15, 2001:db8::/32), private, or Microsoft's own published mail ranges for mail that
comes from other tenants. Domains are reserved ones (``.example``, contoso, fabrikam), except the
freemail providers, which must be real names for freemail rules to mean anything.

Live day (Monday 2026-12-14): ordinary traffic plus one planted scenario for every attack and
abuse pattern of DESIGN.md section 8 and the benign look-alikes of section 13. ``expected.json``
says what each should produce, so tests assert outcomes and not golden totals.

Nothing here imports the parser: the output is raw JSON, and the parser is tested against it.
"""
from __future__ import annotations

import json
import random
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterable, Sequence

LIVE_DAY = datetime(2026, 12, 14, tzinfo=timezone.utc)      # a Monday
MIN, HOUR, DAY = 60.0, 3600.0, 86400.0
KB, MB = 1024, 1024 * 1024

ORG = "contoso.onmicrosoft.com"
OWN = "contoso.com"
OFFICE_IP = "192.0.2.{}"                                    # the office's Internet egress

FREEMAIL = ("gmail.com", "outlook.com", "yahoo.com", "hotmail.com")
FREEMAIL_IP = {"gmail.com": "198.18.240.{}", "yahoo.com": "198.18.241.{}",
               "outlook.com": "40.92.18.{}", "hotmail.com": "40.92.19.{}"}

VIPS = ("margaret.holt", "victor.lindqvist")                # chief executive, finance director
# Mailboxes with a part in a scenario. They behave like everybody else in the baseline, but
# always from the office, so that a new network means something.
VICTIM, SPREADER, HIJACKED = "olivia.marsh", "peter.nolan", "dana.wexler"
FORWARDER, LEAVER, PAYER = "samuel.ortiz", "ingrid.falk", "helen.frost"
BOMBED, TRAVELLER, BUYER = "rachel.tanaka", "leo.brandt", "omar.haddad"
CAST = VIPS + (VICTIM, SPREADER, HIJACKED, FORWARDER, LEAVER, PAYER, BOMBED, TRAVELLER, BUYER)

KEY_PARTNERS = ("fabrikam.com", "adatum.example", "northwind-traders.example", "litware.example",
                "proseware.example", "wideworldprint.example")
VENDOR = "accounts@adatum.example"
BULLETIN = "marketpulse.example"                            # the newsletter that stops
THREAT_DOMAIN = "badactor.example"
SIMULATOR = "phishsim.example"

FIRST = ("alice bob carla david emma farid grace henry isla jonas kate liam maya noah opal paul "
         "quinn rosa stefan tara umar vera walter xenia yusuf zoe anton bella colin dora").split()
LAST = ("johnson smith keller moreau patel novak quist rossi sanders thorne ueda vance wright "
        "yates zimmer abbott becker conway dalton ellis fischer grant hughes irving jensen kemp "
        "larsen mercer norris owens").split()
WORDS_A = ("amber birch cedar delta ember falcon granite harbour indigo juniper kestrel lantern "
           "maple nimbus orchard pebble quarry river summit timber walnut valley willow yarrow "
           "zephyr aspen bramble copper dune elm fern glacier hazel ivory jasper linden meadow "
           "north opal prairie raven silver tidal vista").split()
WORDS_B = ("logistics foods design legal software tools energy textiles press studios partners "
           "research travel supplies systems media farms optics marine training events motors "
           "ceramics consulting robotics gardens interiors packaging").split()
PROJECTS = ("Harbour refit", "Atlas migration", "Riverside lease", "Orion rollout", "Spring range",
            "Depot move", "Line 4 upgrade", "Beacon trial", "Northern tour", "Catalogue refresh",
            "Warehouse audit", "Mercury pilot", "Fleet renewal", "Lighthouse study", "Tender 12",
            "Quayside fit-out", "Solar canopy", "Training week", "Packaging trial", "Site survey",
            "Archive scan", "Water meters", "Canteen refit", "Loading bay")
TOPICS = ("status update", "minutes", "draft plan", "open questions", "timeline", "budget review",
          "drawings", "next steps", "site visit", "revised figures", "agenda", "feedback",
          "risk log", "specification", "photos", "summary")
SMALL_TALK = ("Lunch on Thursday?", "Quick question", "Holiday cover", "Desk move", "Welcome drinks",
              "Parking spaces", "Running late", "Coffee?", "Room booking", "Thanks for today")
MONEY_TOPICS = ("Invoice {} for {}", "Purchase order {} - {}", "Statement {} - {}")
ONE_OFF = ("Introduction from {}", "Speaking at your event", "Question about your products",
           "Job application: analyst", "Request for a brochure", "Visit next week",
           "Follow-up from the trade fair", "Student project enquiry", "Feedback on your website",
           "Availability in January", "Press enquiry from {}", "Sample request")
SPAM = ("You have won a prize {}", "Cheap watches {}", "Verify your account {} now",
        "Invoice {} overdue - payment required", "Your parcel {} is waiting", "Hot stocks this week",
        "Lose weight in {} days", "URGENT: your account {} has been locked", "Casino bonus {}",
        "Grow your business online", "Loan approved ref {}", "Your mailbox password expires")


# ----------------------------------------------------------------------------------- rows
def _iso(ts: float) -> str:
    """`Received` as the reporting service writes it: microseconds, no time zone."""
    return datetime.fromtimestamp(round(ts, 6), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")


def _hour(ts: float) -> str:
    return datetime.fromtimestamp(ts // HOUR * HOUR, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _uuid(rng: random.Random) -> str:
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def to_graph(rec: dict) -> dict:
    """The same row in the Microsoft Graph shape (`o365:graph:messagetrace`)."""
    status = rec["Status"][:1].lower() + rec["Status"][1:]
    return {"id": rec["MessageTraceId"], "senderAddress": rec["SenderAddress"] or "",
            "recipientAddress": rec["RecipientAddress"], "messageId": rec["MessageId"],
            "receivedDateTime": rec["Received"] + "Z", "subject": rec["Subject"] or "",
            "size": rec["Size"], "fromIP": rec["FromIP"] or "", "toIP": rec["ToIP"] or "",
            "status": status}


class Writer:
    """Collects rows in arrival order, with late, repeated and `Pending` ones."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.rows: list[tuple[float, int, dict]] = []

    def _put(self, arrival: float, rec: dict) -> None:
        rec["Index"] = len(self.rows) % 5000
        self.rows.append((arrival, len(self.rows), rec))

    def add(self, ts: float, rec: dict) -> None:
        rng = self.rng
        arrival = ts + rng.uniform(300, 600)
        if rec["Status"] == "Delivered" and rng.random() < 0.01:
            self._put(arrival - 240, {**rec, "Status": "Pending"})
        self._put(arrival, rec)
        if rng.random() < 0.004:                            # the next API window overlaps this one
            self._put(arrival + 900, dict(rec))

    def write(self, path: Path) -> Path:
        self.rows.sort(key=lambda r: r[:2])
        with open(path, "w", encoding="utf-8", newline="\n") as fp:
            for _, _, rec in self.rows:
                fp.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return path


Status = str | Callable[[str], str]


def mix(rng: random.Random, **weights: float) -> Callable[[str], str]:
    """A status drawn per recipient, e.g. ``mix(rng, Delivered=7, Quarantined=3)``."""
    names, w = list(weights), list(weights.values())
    return lambda _rcpt: rng.choices(names, w)[0]


def snd(address: str) -> str:
    return "snd:" + address


def domain(address: str) -> str:
    return address.rsplit("@", 1)[-1]


def registrable(dom: str) -> str:
    return ".".join(dom.split(".")[-2:])                    # no two-level suffixes in this estate


class Estate:
    """Writes messages as the trace shows them, one row per recipient. While `scene` is set, the
    sender's entities are recorded as planted, and the recipients' and network's as touched."""

    def __init__(self, w: Writer) -> None:
        self.w = w
        self.rng = w.rng
        self.scene = ""
        self.planted: dict[str, set[str]] = {}
        self.touched: set[str] = set()

    def message_id(self, sender: str) -> str:
        rng = self.rng
        if domain(sender) == OWN:
            server = f"{rng.choice(('BY5PR08', 'LO2P123', 'AM0PR04', 'DB7PR02'))}MB{rng.randint(1000, 9999)}"
            return f"<{server}{rng.getrandbits(80):020X}@{server}.namprd08.prod.outlook.com>"
        return f"<{rng.getrandbits(64):016x}@{domain(sender) or 'mta.example'}>"

    def send(self, ts: float, sender: str, rcpts: str | Sequence[str], subject: str, *,
             ip: str | None = None, status: Status = "Delivered", size: int = 0, mid: str = "",
             group: str = "", group_status: str = "Expanded") -> str:
        """One message; returns its MessageId. `group` adds the list's own structural row."""
        rng = self.rng
        rcpts = [rcpts] if isinstance(rcpts, str) else list(rcpts)
        mid = mid or self.message_id(sender)
        size = size or int(rng.lognormvariate(10.6, 0.9)) + 4000
        trace = _uuid(rng)
        rows = [(group, group_status)] if group else []
        rows += [(r, status if isinstance(status, str) else status(r)) for r in rcpts]
        for rcpt, st in rows:
            leaves = domain(rcpt) != OWN and st == "Delivered"
            self.w.add(ts, {
                "Organization": ORG, "MessageId": mid, "Received": _iso(ts), "SenderAddress": sender,
                "RecipientAddress": rcpt, "Subject": subject, "Status": st,
                "ToIP": f"198.18.250.{sum(map(ord, domain(rcpt))) % 250 + 1}" if leaves else None,
                "FromIP": ip, "Size": size, "MessageTraceId": trace, "Index": 0,
                "StartDate": _hour(ts), "EndDate": _hour(ts + HOUR)})
        if self.scene:
            self._plant(sender, rcpts, ip)
        return mid

    def _plant(self, sender: str, rcpts: Iterable[str], ip: str | None) -> None:
        ents = self.planted.setdefault(self.scene, set())
        ents.add(snd(sender))
        dom = domain(sender)
        if dom != OWN and dom not in FREEMAIL and "@" in sender:
            ents.add("dom:" + registrable(dom))
        self.touched.update("rcp:" + r for r in rcpts if domain(r) == OWN)
        if ip and ip.startswith(("198.", "203.")):
            self.touched.add("net:" + ip.rsplit(".", 1)[0] + ".0/24")


# ----------------------------------------------------------------------------- population
@dataclass
class Person:
    address: str
    start: float                     # first working hour (UTC)
    home_ip: str
    place: str                       # office | private | cloud: what FromIP shows for this mailbox
    team: list[str] = field(default_factory=list)
    contacts: list[str] = field(default_factory=list)
    projects: list[str] = field(default_factory=list)
    away_ip: str = ""                # set while travelling

    def ip(self, rng: random.Random, home: bool = False) -> str | None:
        if self.away_ip or home:
            return self.away_ip or self.home_ip
        if self.place == "office":
            return OFFICE_IP.format(10 + rng.randrange(4))
        if self.place == "private":
            return f"10.10.{rng.randrange(1, 9)}.{rng.randrange(2, 250)}"
        return rng.choice((None, f"52.96.{rng.randrange(200)}.{rng.randrange(1, 250)}"))


class Population:
    """The people, partners, customers and bulk senders that exist before any scenario."""

    def __init__(self, rng: random.Random, n_people: int = 285) -> None:
        self.rng = rng
        self.domains = [f"{a}-{b}{c}.example" for a in WORDS_A for b in WORDS_B
                        for c in ("", "-group", "-online")]
        rng.shuffle(self.domains)
        self.noise: set[str] = set()                        # senders of filtered spam

        self.partner_ip: dict[str, str] = {}
        self.contacts: list[str] = []
        for i, dom in enumerate(KEY_PARTNERS + tuple(self.domain() for _ in range(30))):
            # a third of the partners are Microsoft 365 tenants too; the rest have a mail server
            self.partner_ip[dom] = f"40.107.{i}.{{}}" if i % 3 == 2 else f"198.18.{i + 1}.{{}}"
            self.contacts += [f"{n}@{dom}" for n in self.names(rng.randint(3, 6))]
        self.customers = [f"{n}{rng.choice(('', '.', '_'))}{rng.randrange(10, 99)}@{rng.choice(FREEMAIL)}"
                          for n in self.names(250)]
        self.hosting = [f"198.18.{100 + i}.{{}}" for i in range(40)]    # shared mail hosts
        self.spam_nets = [f"198.19.{160 + i}.{{}}" for i in range(60)]

        names = list(CAST) + [n for n in self.names(n_people) if n not in CAST][:n_people - len(CAST)]
        self.people = [Person(f"{n}@{OWN}", rng.choice((7.0, 7.5, 8.0, 8.5, 9.0)),
                              f"198.18.{180 + i % 60}.{rng.randrange(1, 250)}",
                              "office" if n in CAST else rng.choice(("office", "private", "cloud")))
                       for i, n in enumerate(names)]
        self.by_name = {p.address.split("@")[0]: p for p in self.people}
        self.staff = [p.address for p in self.people]
        for i, p in enumerate(self.people):
            block = i // 12 * 12
            p.team = [a for a in self.staff[block:block + 12] if a != p.address]
            p.contacts = rng.sample(self.contacts, rng.randint(2, 6))
            p.projects = rng.sample(PROJECTS, 3)
        self.crowd = [a for a in self.staff if a.split("@")[0] not in CAST]     # nobody's victim yet

        self.newsletters = []
        for i in range(12):
            dom = self.domain()
            verp = i % 4 == 0                               # one bounce address per edition
            self.newsletters.append((f"bounce-{{}}@{dom}" if verp else f"news@{dom}",
                                     f"198.18.{60 + i}.{{}}", f"{dom.split('-')[0].title()} daily briefing",
                                     rng.sample(self.staff, rng.randint(20, 60)), rng.uniform(5, 10)))
        self.new_supplier = self.domain()
        self.bulletin_readers = rng.sample(self.staff, 70)

    def domain(self) -> str:
        return self.domains.pop()

    def names(self, n: int) -> list[str]:
        combos = [f"{f}.{l}" for f in FIRST for l in LAST]
        return self.rng.sample(combos, n)

    def ip_of(self, address: str) -> str:
        dom = domain(address)
        return (self.partner_ip.get(dom) or FREEMAIL_IP[dom]).format(self.rng.randrange(20, 24))


def _subject(rng: random.Random, projects: Sequence[str]) -> str:
    if rng.random() < 0.04:
        return rng.choice(MONEY_TOPICS).format(rng.randrange(1000, 9999), rng.choice(projects))
    if rng.random() < 0.08:
        return rng.choice(SMALL_TALK)
    return f"{rng.choice(projects)}: {rng.choice(TOPICS)}"


def _person_day(es: Estate, pop: Population, p: Person, day: float, weekday: int) -> None:
    """One person's own mail, with the replies partners send and the ones they get back."""
    rng = es.rng
    n = rng.randint(1, 2) if weekday >= 5 else rng.randint(2, 7)
    # office staff work from home on one fixed weekday, so the live Monday's homes are known
    home = p.place == "office" and not p.address.startswith(CAST) and hash_mod(p.address, 5) == weekday
    ip = p.ip(rng, home)
    for _ in range(n):
        ts = day + (p.start + rng.uniform(0, 9)) * HOUR
        subject = _subject(rng, p.projects)
        if rng.random() < 0.68:
            es.send(ts, p.address, rng.sample(p.team, rng.choice((1, 1, 1, 2, 3))), subject, ip=ip)
            continue
        contact = rng.choice(p.contacts)
        cc = [rng.choice(p.team)] if rng.random() < 0.2 else []
        if rng.random() < 0.45:                             # they write first
            es.send(ts, contact, [p.address] + cc, subject, ip=pop.ip_of(contact),
                    status="Quarantined" if rng.random() < 0.002 else "Delivered")
            es.send(ts + rng.uniform(4 * MIN, 90 * MIN), p.address, contact, "RE: " + subject, ip=ip)
        else:
            es.send(ts, p.address, [contact] + cc, subject, ip=ip,
                    status="Failed" if rng.random() < 0.01 else "Delivered")
            if rng.random() < 0.6:
                es.send(ts + rng.uniform(5 * MIN, 150 * MIN), contact, p.address, "RE: " + subject,
                        ip=pop.ip_of(contact))


def hash_mod(text: str, n: int) -> int:
    """A stable small hash (Python's own is salted per process)."""
    return sum(map(ord, text)) % n


def _systems_day(es: Estate, pop: Population, day: float, weekend: bool) -> None:
    """Mail that no person writes: newsletters, notifiers, reports, lists."""
    rng = es.rng
    for sender, net, title, readers, hour in pop.newsletters:
        if weekend and hash_mod(title, 3):
            continue
        date = datetime.fromtimestamp(day, timezone.utc).strftime("%d %b")
        t = day + hour * HOUR + rng.uniform(0, 10 * MIN)
        for r in readers:                                   # one message per reader, as list servers do
            t += rng.uniform(0.2, 3)
            es.send(t, sender.format(f"{rng.randrange(10 ** 7, 10 ** 8)}"), r, f"{title} {date}",
                    ip=net.format(12), size=61_000 + rng.randrange(900))

    def notify(sender: str, ip: str | None, subject: str, n: int, to: Sequence[str], size: int = 9000) -> None:
        for _ in range(n):
            ts = day + rng.uniform(6, 19) * HOUR
            es.send(ts, sender, rng.choice(to), subject.format(rng.randrange(10 ** 4, 10 ** 5)), ip=ip,
                    size=size + rng.randrange(600))
    k = 0.2 if weekend else 1.0
    notify("tickets@litware.example", "198.18.90.7", "Ticket {} was updated", int(60 * k), pop.staff)
    notify("no-reply@proseware.example", "198.18.91.7", "Your booking {} is confirmed", int(60 * k), pop.staff)
    notify(f"it-support@{OWN}", "10.10.1.20", "Request {} logged with the service desk", int(30 * k), pop.staff)
    notify(f"scanner@{OWN}", "10.10.1.31", "Scan {} from printer", int(35 * k), pop.staff, 700_000)
    # the identity provider's resets carry a password subject every single day: a trap
    notify("notify@identityhub.example", "198.18.92.9", "Your password reset request {}", int(40 * k), pop.staff)

    ops = [f"it-operations@{OWN}", pop.staff[40]]
    for h in range(24):
        es.send(day + h * HOUR + 5 * MIN + rng.uniform(0, 2), f"backup@{OWN}", ops,
                "Hourly backup report: OK", ip="10.10.1.5", size=15_200)
    es.send(day + 5.5 * HOUR + rng.uniform(0, 20), "reports@fabrikam.com", rng.sample(pop.staff[:12], 6),
            "Daily stock report", ip=pop.partner_ip["fabrikam.com"].format(30), size=240_000)
    for h in (6, 12, 18):
        es.send(day + h * HOUR + 30 * MIN + rng.uniform(0, 30), f"erp-batch@{OWN}",
                [rng.choice(pop.contacts) for _ in range(2)], f"Order confirmation {rng.randrange(10 ** 5)}",
                ip="10.10.1.44", size=33_000)
    if weekend:
        return
    for i in range(10):                                     # team lists: Expanded, then the members
        team = pop.staff[i * 12:i * 12 + 12]
        es.send(day + rng.uniform(8, 16) * HOUR, rng.choice(team), team, f"{PROJECTS[i]}: standup notes",
                ip="10.10.5.42", group=f"team{i + 1}@{OWN}")
    es.send(day + 9.2 * HOUR, rng.choice(pop.contacts[:5]), f"service.desk@{OWN}", "Site access request",
            ip=pop.partner_ip["fabrikam.com"].format(30), group=f"helpdesk@{OWN}", group_status="Resolved")
    # a partner's forwarding address: the sender is rewritten (SRS) and differs every time
    srs = f"sales+SRS={rng.getrandbits(20):05x}=IX=fabrikam.com=orders@litware.example"
    es.send(day + rng.uniform(9, 15) * HOUR, srs, f"service.desk@{OWN}", "Order book", ip="198.18.90.8")


def _strangers_day(es: Estate, pop: Population, day: float, weekend: bool) -> None:
    """People nobody knows yet, customers, bounces and the spam that the filter stops."""
    rng = es.rng
    support = f"support@{OWN}"
    for _ in range(4 if weekend else 28):
        c = rng.choice(pop.customers)
        ts = day + rng.uniform(7, 20) * HOUR
        about = rng.choice(("where is it?", "wrong colour", "thank you", "return"))
        subject = f"Order {rng.randrange(10 ** 4, 10 ** 5)}: {about}"
        es.send(ts, c, support, subject, ip=pop.ip_of(c))
        if not weekend:
            es.send(ts + rng.uniform(10 * MIN, 2 * HOUR), support, c, "RE: " + subject, ip="10.10.2.8")
    for _ in range(6 if weekend else 32):
        dom = pop.domain()
        who, title = pop.names(1)[0], dom.split(".")[0].replace("-", " ").title()
        es.send(day + rng.uniform(6, 19) * HOUR, f"{who}@{dom}", rng.choice(pop.staff),
                rng.choice(ONE_OFF).format(title), ip=rng.choice(pop.hosting).format(rng.randrange(2, 250)))
    for _ in range(3 if weekend else 7):
        r = rng.choice(pop.staff)
        es.send(day + rng.uniform(8, 18) * HOUR, "<>", r, "Undeliverable: " + _subject(rng, PROJECTS), ip=None)
    for _ in range(26):
        dom = f"{rng.choice(WORDS_A)}{rng.randrange(100, 999)}.test"
        sender = f"{rng.choice(('info', 'offer', 'service', 'admin', 'win'))}@{dom}"
        blocked = mix(rng, FilteredAsSpam=8, Quarantined=2)
        subject = rng.choice(SPAM).format(rng.randrange(100, 9999))
        ip, t = rng.choice(pop.spam_nets).format(rng.randrange(2, 250)), day + rng.uniform(0, 23) * HOUR
        for r in rng.sample(pop.staff, rng.choice((1, 1, 2, 3, 5, 8))):
            t += rng.uniform(0.3, 20)
            es.send(t, sender, r, subject, ip=ip, status=blocked, size=rng.randrange(4000, 14000))
        pop.noise.update((snd(sender), "dom:" + dom))


def _campaign_mailboxes(es: Estate, pop: Population, day: float) -> None:
    """The own bulk senders. They run on Mondays, Wednesdays and Fridays, live day included:
    benign look-alikes of a compromised mailbox, with the history that tells them apart."""
    rng = es.rng
    t = day + 10 * HOUR + rng.uniform(0, 15 * MIN)
    es.scene = "marketing_blast"
    for r in rng.sample(pop.customers, 130) + rng.sample(pop.contacts, 20):
        t += rng.uniform(0.5, 4)
        es.send(t, f"marketing@{OWN}", r, "New season offers from Contoso", ip="10.10.3.15", size=88_000,
                status=mix(rng, Delivered=97, Failed=3))
    es.scene = "payroll_run"
    t = day + 14 * HOUR + rng.uniform(0, 10 * MIN)
    for r in rng.sample(pop.staff, 110):
        t += rng.uniform(0.5, 3)
        es.send(t, f"payroll@{OWN}", r, "Your payslip is available", ip="10.10.3.21", size=52_000)
    es.scene = "all_staff_mail"
    es.send(day + 11.5 * HOUR + rng.uniform(0, 20 * MIN), f"internal.comms@{OWN}", pop.staff,
            rng.choice(("Town hall on Thursday", "Canteen menu and opening hours", "Car park works this week")),
            ip="10.10.3.30", group=f"all-staff@{OWN}")
    es.scene = ""


def ordinary_day(es: Estate, pop: Population, day: float, *, live: bool = False) -> None:
    rng = es.rng
    weekday = datetime.fromtimestamp(day, timezone.utc).weekday()
    weekend = weekday >= 5
    for p in pop.people:
        cast = p.address.split("@")[0] in CAST
        if rng.random() < (0.05 if weekend else 1.0 if cast else 0.93):
            _person_day(es, pop, p, day, weekday)
    _systems_day(es, pop, day, weekend)
    _strangers_day(es, pop, day, weekend)
    if weekday in (0, 2, 4):
        _campaign_mailboxes(es, pop, day)
    if not weekend:
        # large files to the printing house, every working day
        es.scene = "large_usual_send"
        for h in (9.5, 11, 15):
            es.send(day + h * HOUR + rng.uniform(0, 20 * MIN), f"design.studio@{OWN}",
                    "prepress@wideworldprint.example", f"Catalogue pages {rng.randrange(10, 99)}",
                    ip="10.10.4.12", size=int(rng.uniform(14, 21) * MB))
        es.scene = ""
        # accounts at a supplier: invoices to accounts payable, always from their own server
        es.send(day + 9 * HOUR + rng.uniform(0, 2 * HOUR), VENDOR, f"accounts.payable@{OWN}",
                f"Invoice {rng.randrange(8000, 8999)}", ip=pop.ip_of(VENDOR), size=130_000)
    if not live:
        for h in range(0, 24, 3):                           # eight editions a day, then silence
            t = day + h * HOUR + rng.uniform(0, 5 * MIN)
            for r in pop.bulletin_readers:
                t += rng.uniform(0.05, 0.4)
                if h < 6 and hash_mod(r, 4):
                    continue
                es.send(t, f"desk@{BULLETIN}", r, "Market pulse: prices at the hour", ip="198.18.93.5",
                        size=22_400)


# ------------------------------------------------------------------------ planted attacks
def _blast(es: Estate, start: float, minutes: float, sender: str, rcpts: Sequence[str], subject: str,
           ip: str, status: Status, size: int = 0) -> float:
    """One message per recipient, spread over `minutes`; returns the time of the last one."""
    size = size or es.rng.randrange(7000, 24000)
    ts = start
    for r, at in zip(rcpts, sorted(es.rng.uniform(0, minutes * MIN) for _ in rcpts)):
        ts = start + at
        es.send(ts, sender, r, subject, ip=ip, status=status, size=size + es.rng.randrange(60))
    return ts


def _outsiders(es: Estate, pop: Population, n: int, n_domains: int) -> list[str]:
    """`n` external addresses that the organisation has not written to."""
    doms = [pop.domain() for _ in range(n_domains)]
    return [f"{name}@{doms[i % n_domains]}" for i, name in enumerate(pop.names(n))]


def _phishing(es: Estate, pop: Population, day: float) -> None:
    rng, crowd = es.rng, pop.crowd
    filtered = mix(rng, Delivered=62, FilteredAsSpam=26, Quarantined=12)
    es.scene = "phishing_blast"
    _blast(es, day + 6.4 * HOUR, 22, "dispatch@parcel-hub-notice.example", rng.sample(crowd, 95),
           "Your parcel could not be delivered - action required", "198.19.1.14", filtered)
    es.scene = "credential_phish"
    _blast(es, day + 9.1 * HOUR, 35, "helpdesk@mailbox-renewal.example", rng.sample(crowd, 14),
           "Your password expires today: verify your account", "198.19.2.61", mix(rng, Delivered=8, Quarantined=2))
    es.scene = "brand_impersonation"
    _blast(es, day + 13.2 * HOUR, 50, "security-alert@paypal-secure-login.example", rng.sample(crowd, 9),
           "URGENT: Your account has been locked – verify now", "198.19.3.45",
           mix(rng, Delivered=6, FilteredAsSpam=4))
    es.scene = "lookalike_domain_sender"        # vv for w in a partner's name
    _blast(es, day + 10.3 * HOUR, 25, "billing@northvvind-traders.example",
           [f"accounts.payable@{OWN}", f"finance@{OWN}", crowd[3]], "Invoice 7741 - payment required",
           "198.19.4.20", "Delivered", 140_000)
    es.scene = "own_domain_spoof"
    _blast(es, day + 7.8 * HOUR, 18, f"it-helpdesk@{OWN}", rng.sample(crowd, 16),
           "Mailbox password expiry: confirm your login", "203.0.113.61", mix(rng, Delivered=6, Quarantined=4))
    es.scene = "thread_hijack_lure"
    _blast(es, day + 15.1 * HOUR, 40, f"r.dietz@{pop.domain()}", rng.sample(crowd, 5),
           "RE: Outstanding invoice - updated payment details", "198.19.5.90", "Delivered", 310_000)
    es.scene = "threat_list_hit"
    _blast(es, day + 16.0 * HOUR, 30, f"invoice@{THREAT_DOMAIN}", rng.sample(crowd, 4),
           "Order documents for review", "198.19.6.88", mix(rng, Delivered=5, Quarantined=5), 2_400_000)

    # the filter stops the first tries; two hours later the same subject passes
    es.scene = "filter_evasion_retry"
    targets = rng.sample(crowd, 14)
    subject = "Overdue invoice {}: payment required"
    _blast(es, day + 8.2 * HOUR, 20, "billing@ledger-remit.example", targets[:9], subject.format(5512),
           "198.19.7.12", mix(rng, FilteredAsSpam=5, Quarantined=5))
    _blast(es, day + 9.9 * HOUR, 15, "billing@ledger-remit.example", targets[4:], subject.format(5513),
           "198.19.7.13", "Delivered")

    # many throw-away domains, a handful of messages each, one subject
    es.scene = "snowshoe_campaign"
    for i in range(22):
        sender = f"{rng.choice(('account', 'notice', 'service'))}@{pop.domain()}"
        _blast(es, day + 11 * HOUR + rng.uniform(0, 3 * HOUR), 8, sender, rng.sample(crowd, rng.randint(3, 6)),
               f"Action required: confirm your account details {rng.randrange(1000, 9999)}",
               f"198.19.{20 + i}.{rng.randrange(2, 250)}", mix(rng, Delivered=6, FilteredAsSpam=4), 9100)

    es.scene = "recipient_harvest"
    real = set(rng.sample(crowd, 7))
    guesses = [f"{n}@{OWN}" for n in pop.names(150) if f"{n}@{OWN}" not in pop.staff][:58] + sorted(real)
    rng.shuffle(guesses)
    _blast(es, day + 2.3 * HOUR, 45, f"info@{pop.domain()}", guesses, "Hello", "198.19.8.33",
           lambda r: "Delivered" if r in real else "Failed", 3100)


def _fraud(es: Estate, pop: Population, day: float) -> None:
    rng = es.rng
    payer = f"{PAYER}@{OWN}"
    es.scene = "bec_payment_lure"               # the chief executive's name at a freemail provider
    ceo = f"{VIPS[0]}@gmail.com"
    subject = "Urgent wire transfer needed today"
    es.send(day + 9.6 * HOUR, ceo, payer, subject, ip=pop.ip_of(ceo), size=6200)
    es.send(day + 9.7 * HOUR, ceo, f"finance@{OWN}", subject, ip=pop.ip_of(ceo), size=6180)
    es.scene = "engaged_with_lure"
    es.send(day + 10.05 * HOUR, payer, ceo, "RE: " + subject, ip=pop.by_name[PAYER].ip(rng), size=9100)
    es.scene = "bec_payment_lure"
    es.send(day + 10.3 * HOUR, ceo, payer, "RE: " + subject, ip=pop.ip_of(ceo), size=11_900)
    es.scene = "payroll_diversion"
    es.send(day + 11.2 * HOUR, "carla.moreau.home@outlook.com", [f"payroll@{OWN}", f"hr@{OWN}"],
            "Change of bank account for my salary - direct deposit", ip="40.92.18.55", size=7400)
    es.scene = "vendor_account_compromise"
    for m, r in ((0, "accounts.payable"), (18, "finance"), (47, PAYER)):
        es.send(day + 13.5 * HOUR + m * MIN, VENDOR, f"{r}@{OWN}", "Updated bank details for payment of open invoices",
                ip="198.19.9.140", size=96_000 + m)


def _mailbox_abuse(es: Estate, pop: Population, day: float) -> None:
    rng = es.rng
    es.scene = "compromised_mailbox_outbound"
    _blast(es, day + 19.2 * HOUR, 48, f"{HIJACKED}@{OWN}", _outsiders(es, pop, 170, 70),
           "Shared document: please review and sign", "198.19.10.77", mix(rng, Delivered=84, Failed=16))
    es.scene = "internal_phish_spread"
    _blast(es, day + 14.6 * HOUR, 14, f"{SPREADER}@{OWN}", rng.sample(pop.crowd, 42),
           "Please verify your password for the new payroll portal", OFFICE_IP.format(11), "Delivered")
    es.scene = ""

    # a mailbox rule copies everything that arrives to a private address, from seven on
    box, seen = f"{FORWARDER}@{OWN}", set()
    for h in sorted(rng.uniform(7.5, 17.5) for _ in range(8)):
        contact = rng.choice(pop.contacts)
        es.send(day + h * HOUR, contact, box, _subject(rng, PROJECTS), ip=pop.ip_of(contact))
    es.scene = "auto_forward_exfil"
    for _, _, r in list(es.w.rows):
        ts = datetime.fromisoformat(r["Received"] + "+00:00").timestamp()
        if (r["RecipientAddress"] == box and r["Status"] == "Delivered" and ts >= day + 7 * HOUR
                and r["MessageTraceId"] not in seen):
            seen.add(r["MessageTraceId"])
            es.send(ts + rng.uniform(2, 25), box, "s.ortiz.archive@gmail.com", r["Subject"],
                    size=r["Size"] + 900, mid=r["MessageId"])

    es.scene = "bulk_external_exfil"
    for i in range(6):
        es.send(day + 18.1 * HOUR + i * rng.uniform(5, 8) * MIN, f"{LEAVER}@{OWN}", "i.falk.private@gmail.com",
                f"Archive part {i + 1}", ip=OFFICE_IP.format(12), size=int(rng.uniform(15, 23) * MB))

    es.scene = "mail_bomb"                      # sign-up confirmations from everywhere, for one mailbox
    victim = f"{BOMBED}@{OWN}"
    welcome = ("Confirm your subscription to {}", "Welcome to {}", "{}: please confirm your sign-up",
               "Thanks for joining {}", "Your {} registration", "Activate your {} newsletter")
    for _ in range(170):
        dom = pop.domain()
        title = dom.split(".")[0].replace("-", " ").title()
        for _ in range(rng.choice((1, 1, 2, 3))):
            es.send(day + 12.1 * HOUR + rng.uniform(0, 50 * MIN), f"hello@{dom}", victim,
                    rng.choice(welcome).format(title), ip=rng.choice(pop.hosting).format(rng.randrange(2, 250)),
                    status=mix(rng, Delivered=9, FilteredAsSpam=1))


def _full_chain(es: Estate, pop: Population, day: float) -> None:
    """Look-alike of the own domain: guessed addresses, a lure, one reply, then that mailbox is
    used from a new network to write to colleagues and to the outside."""
    rng = es.rng
    es.scene = "full_kill_chain"
    victim, desk, ip = f"{VICTIM}@{OWN}", "service.desk@cont0so.example", "198.51.100.23"
    guesses = [f"{n}@{OWN}" for n in pop.names(80) if f"{n}@{OWN}" not in pop.staff][:34]
    _blast(es, day + 5.2 * HOUR, 25, "info@cont0so.example", guesses + rng.sample(pop.crowd, 4), "Test",
           ip, lambda r: "Failed" if r in guesses else "Delivered", 2900)
    lure = "Action required: verify your Contoso password"
    others = rng.sample(pop.crowd, 13)
    _blast(es, day + 8.1 * HOUR, 12, desk, others[:4], lure, ip, "Quarantined")
    _blast(es, day + 8.4 * HOUR, 9, desk, others[4:] + [victim], lure, ip, "Delivered")
    es.send(day + 8.95 * HOUR, victim, desk, "RE: " + lure, ip=pop.by_name[VICTIM].ip(rng), size=8800)
    stolen = "203.0.113.140"
    _blast(es, day + 11.3 * HOUR, 16, victim, rng.sample(pop.crowd, 48),
           "Shared document: sign in with your password to review", stolen, "Delivered")
    _blast(es, day + 11.9 * HOUR, 38, victim, _outsiders(es, pop, 120, 50), "Invoice 2207 - new bank details",
           stolen, mix(rng, Delivered=88, Failed=12))
    es.scene = ""


def _abuse(es: Estate, pop: Population, day: float) -> None:
    rng = es.rng
    es.scene = "unsolicited_bulk"
    _blast(es, day + 10.8 * HOUR, 55, "hello@brightleads-webinars.example", rng.sample(pop.staff, 130),
           "Free webinar: smarter warehouses", "198.19.11.9", mix(rng, Delivered=95, FilteredAsSpam=5), 48_000)
    es.scene = "backscatter"                    # someone else forged this address; the bounces come here
    for _ in range(55):
        es.send(day + 3.5 * HOUR + rng.uniform(0, 70 * MIN), "<>", f"info@{OWN}",
                "Undeliverable: Cheap flights", ip=f"198.18.{rng.randrange(100, 140)}.9", size=7300)
    es.scene = "misconfigured_sender"           # a batch job keeps trying an address that is gone
    for i in range(44):
        es.send(day + 7 * HOUR + i * 6 * MIN + rng.uniform(0, 20), f"erp-batch@{OWN}",
                "orders@closed-supplier.example", f"Order confirmation {rng.randrange(10 ** 5)}",
                ip="10.10.1.44", status="Failed", size=33_000)
    es.scene = ""


def _benign_live(es: Estate, pop: Population, day: float) -> None:
    rng = es.rng
    es.scene = "phishing_simulation"
    _blast(es, day + 9.4 * HOUR, 40, f"awareness@{SIMULATOR}", rng.sample(pop.crowd, 60),
           "Your password expires today: verify your account now", "198.19.12.25", "Delivered")
    es.scene = "new_supplier"                   # the buyer asked for this quotation last Friday
    who = f"sales@{pop.new_supplier}"
    buyer = f"{BUYER}@{OWN}"
    es.send(day + 8.7 * HOUR, who, buyer, "RE: Request for quotation: loading ramps", ip="198.19.13.8")
    es.send(day + 9.5 * HOUR, buyer, who, "RE: Request for quotation: loading ramps", ip=pop.by_name[BUYER].ip(rng))
    es.send(day + 13.9 * HOUR, who, [buyer, f"accounts.payable@{OWN}"], "Invoice 1001 for loading ramps",
            ip="198.19.13.8", size=120_000)
    es.scene = ""


# One lure, worded anew for every message. Some name no word of the lexicon.
SIGN_IN_WORDINGS = (
    "Your password stops working tonight", "Please verify your account before Friday",
    "We noticed unusual activity on the company mailbox", "Mailbox storage limit reached",
    "Security alert for {}", "Multi-factor enrolment is still missing", "Unusual sign-in from Lisbon",
    "Keep access: confirm your identity today", "Two weeks left on the old webmail",
    "{}, this passcode was used twice", "Colleagues have moved to the new single sign-on",
    "Login attempt stopped by the service desk", "Credentials expire with the migration",
    "Action needed: reactivate remote access", "Webmail closes at noon", "Someone asked for a one-time code",
    "The authenticator app lost its pairing", "Did the profile change come from you?",
    "Three passwords found in an old backup", "Validate your account after the holiday")
OUTREACH_WORDINGS = (
    "{}, a thought on pallet handling", "Fewer empty miles for the depot?", "How others cut picking errors",
    "Saw the trade fair talk", "{}, could we compare notes on forklifts", "Is dock scheduling on the list for spring?",
    "Case study: cold storage in Utrecht", "Ten minutes about shelving, {}?", "Winter stock and slow movers",
    "Two ideas after reading the annual report", "Who looks after returns handling?", "Labels that survive the freezer",
    "{}, congratulations on the new site", "Robots or people for night shifts?", "Benchmark figures from similar warehouses",
    "Would a pilot in one aisle help?", "Closing the loop, {}", "Any news about the mezzanine?")
PAYMENT_OUTREACH_WORDINGS = (
    "{}, a thought on late payments", "Fewer overdue invoices?", "How others automate invoice capture", "Paying suppliers faster",
    "Payment runs without spreadsheets", "Purchase order matching, {}?", "Benchmarks on overdue balances", "Would a payments pilot help?",
    "Closing the loop on invoice approval", "Who owns remittance advice today?", "Invoices and winter cash flow", "Last note on payment terms")
# what ten people of a new partner firm write about; half of it names money
PARTNER_WORDINGS = (
    "Invoice query for November", "Draft agenda for Thursday", "Payment to the printer", "Bank details for the landlord",
    "Office keys and badges", "Purchase order with no reference", "Overdue list for review", "Remittance advice for the audit",
    "Archive boxes in the basement", "Introduction and holiday cover")
COMMITS = ("Fix rounding in totals", "Add retry to importer", "Bump parser library", "Remove dead settings page",
           "Speed up nightly export", "Correct typo in help text", "Handle empty basket", "Rename warehouse table",
           "Cache tariff lookup", "Drop support for old printers")
ISSUES = ("printer on floor three is jammed", "new badge for a contractor", "projector shows no picture",
          "cannot open the shared calendar", "keyboard missing keys", "wifi drops in the canteen",
          "request for a second screen", "slow laptop after update")
HEADLINES = ("Why ports are getting quieter", "Five lessons from a flooded depot", "The return of the barge",
             "Paper prices settle at last", "What drivers want from planners", "A museum of shipping containers",
             "Electric vans in the snow", "Small parcels, big headaches")


def _adaptive(es: Estate, pop: Population, day: float) -> None:
    """Lures that are worded anew for every mailbox, and a group that changes until it gets through."""
    rng, crowd = es.rng, pop.crowd

    def worded(start: float, minutes: float, sender: str, ip: str, rcpts: Sequence[str], wordings: Sequence[str],
               status: Status = "Delivered") -> None:
        for r, text, at in zip(rcpts, wordings, sorted(rng.uniform(0, minutes * MIN) for _ in rcpts)):
            first = r.split(".")[0].title()
            es.send(start + at, sender, r, text.format(first), ip=ip, status=status, size=rng.randrange(7000, 30000))

    es.scene = "polymorphic_lure"
    worded(day + 9.3 * HOUR, 32, "notice@staff-desk-portal.example", "198.19.50.21", rng.sample(crowd, 20),
           rng.sample(SIGN_IN_WORDINGS, 20))
    es.scene = "adaptive_group"                 # the same mailboxes: blocked, blocked, then through
    boxes = rng.sample(crowd, 7)
    for h, ip, who, words, status in (
            (8.5, "198.19.51.7", "accounts", ("Overdue invoice, final reminder",) * 7, "Quarantined"),
            (10.1, "198.19.52.7", "ledger", ("Remittance advice for December", "Bank details for the open balance") * 4,
             "FilteredAsSpam"),
            (12.4, "198.19.53.7", "office", ("Could we settle the November payment?", "Small question about an invoice",
                                             "Our new IBAN, as discussed", "Purchase order still unpaid",
                                             "Wire transfer returned by the bank", "Outstanding balance after the audit",
                                             "Payment run on Thursday"), "Delivered")):
        worded(day + h * HOUR, 25, f"{who}@{pop.domain()}", ip, boxes, words, status)
    es.scene = "slow_varied_lure"               # four mailboxes in a day: too little to judge
    for i, (r, text) in enumerate(zip(rng.sample(crowd, 4), ("Shared document for the board", "Voicemail from reception",
                                                             "Please have the scanned document ready", "New fax message"))):
        es.send(day + (7 + 3 * i) * HOUR + rng.uniform(0, HOUR), "desk@meridian-papers.example", r, text,
                ip="198.19.59.4", size=21_000)

    # honest mail whose subjects differ as much. Two senders share a mail service each
    es.scene = "sales_outreach"
    worded(day + 9 * HOUR, 420, "jonas@dockflow-software.example", "198.19.55.4", rng.sample(crowd, 12),
           rng.sample(OUTREACH_WORDINGS, 12))
    es.scene = "varied_titles"                  # a paper that sends each reader the article picked for them
    for r, text in zip(rng.sample(crowd, len(HEADLINES)), HEADLINES):
        es.send(day + rng.uniform(6, 18) * HOUR, "stories@freightletter.example", r, text, ip="198.19.56.4", size=52_000)
    es.scene = "code_hosting"
    for _ in range(24):
        es.send(day + rng.uniform(8, 18) * HOUR, "notifications@codeforge.example", rng.choice(crowd[:7]),
                f"[contoso/{rng.choice(('billing', 'portal', 'stock'))}] {rng.choice(COMMITS)} (#{rng.randrange(100, 999)})",
                ip="198.19.55.4", size=12_000)
    es.scene = "new_ticket_system"
    for _ in range(11):
        es.send(day + rng.uniform(8, 18) * HOUR, "support@helpdeskly.example", rng.choice(crowd),
                f"[Ticket {rng.randrange(10 ** 4, 10 ** 5)}] {rng.choice(ISSUES)}", ip="198.19.56.4", size=9000)
    es.scene = "personal_marketing"             # mail merge, with a word of the lexicon in it
    for r in rng.sample(crowd, 15):
        es.send(day + 15 * HOUR + rng.uniform(0, HOUR), "hello@giftbox-club.example", r,
                f"{r.split('.')[0].title()}, your parcel of {rng.choice(('tea', 'cheese', 'candles', 'soap', 'coffee'))} is ready",
                ip="198.19.59.4", size=44_000)
    es.scene = "resent_invoice"                 # quarantined, then sent again under another subject
    who = f"billing@{pop.domain()}"
    es.send(day + 9.1 * HOUR, who, [f"accounts.payable@{OWN}", f"finance@{OWN}"], "Invoice 4410", ip="198.19.60.4",
            status="Quarantined", size=90_000)
    es.send(day + 11.6 * HOUR, who, [f"accounts.payable@{OWN}", f"finance@{OWN}"], "Second try: our invoice for November",
            ip="198.19.60.4", size=90_000)
    es.scene = "payments_outreach"              # honest, but every subject is about the lure theme "money"
    worded(day + 9.2 * HOUR, 400, "mila@clearledger-tools.example", "198.19.61.4", rng.sample(crowd, 12),
           rng.sample(PAYMENT_OUTREACH_WORDINGS, 12))
    es.scene = "new_partner_firm"               # ten people of one firm, one letter each
    for i, (first, text) in enumerate(zip(FIRST, PARTNER_WORDINGS)):
        es.send(day + (8 + 0.8 * i) * HOUR + rng.uniform(0, HOUR), f"{first.lower()}@harbour-advisers.example", rng.choice(crowd), text,
                ip="40.107.2.21", size=24_000)     # a tenant like any other
    es.scene = "supplier_after_spam"            # one distribution list: spam to it is stopped, then a new supplier writes
    desk = [f"{n}@{OWN}" for n in ("accounts.payable", "finance")] + rng.sample(crowd, 2)
    es.send(day + 8.2 * HOUR, "bill@quick-dues.example", desk, "Overdue invoice, final reminder", ip="40.107.5.22", status="Quarantined")
    es.send(day + 13.1 * HOUR, "office@shelfworks-joinery.example", desk, "Invoice 2210 for the shelves", ip="40.107.8.20", size=80_000)
    es.scene = ""


def _plant_live(es: Estate, pop: Population, live: float) -> None:
    # new parts go last: the rows of the others then stay as they are
    for part in (_phishing, _fraud, _mailbox_abuse, _full_chain, _abuse, _benign_live, _adaptive):
        part(es, pop, live)
        es.scene = ""


# -------------------------------------------------------------------------- expectations
@dataclass(frozen=True)
class Expectation:
    name: str
    entities: tuple[str, ...]        # exact entity ids, or prefixes ending in "*"
    signals: tuple[str, ...] = ()    # each on at least one flagged session of the entities
    patterns: tuple[str, ...] = ()   # each among matched_patterns of one of the sessions
    types: tuple[str, ...] = ()      # each on at least one unsuppressed anomaly
    min_verdict: str = "suspicious"
    max_verdict: str = "likely_malicious"
    require_flag: bool = True
    suppressed: bool = False         # flagged, but as an authorised sender: benign and left out
    not_patterns: tuple[str, ...] = ()   # none may be the top match
    campaign: dict | None = None     # {"min_entities", "min_domains", "min_networks"}
    kill_chain: dict | None = None   # {"full_chain", "stages": [...], "missing": [...]}
    vanished: bool = False           # the entities' archetype is gone or much rarer


LM, SUS, BENIGN_V = "likely_malicious", "suspicious", "benign"
PLANTED = "@planted"                 # replaced by the seed's concrete entities (random domains)
ATTACK_SELF = ("compromised_mailbox_outbound", "internal_phish_spread")


def _own(name: str) -> str:
    return snd(f"{name}@{OWN}")


def _harmless(name: str, *entities: str, **kw) -> Expectation:
    kw.setdefault("max_verdict", BENIGN_V)
    return Expectation(name, entities, min_verdict=BENIGN_V, require_flag=False, **kw)


def expectations() -> tuple[tuple[Expectation, ...], tuple[Expectation, ...]]:
    """(attacks and abuse, benign look-alikes)."""
    E = Expectation
    scen = (
        E("phishing_blast", ("snd:dispatch@parcel-hub-notice.example",), ("recipient_fanout", "blocked_mail"),
          ("phishing_blast",), min_verdict=LM),
        E("credential_phish", ("snd:helpdesk@mailbox-renewal.example",), ("credential_lure",),
          ("credential_phish",)),
        E("brand_impersonation", ("snd:security-alert@paypal-secure-login.example",),
          ("brand_lookalike", "credential_lure"), ("brand_impersonation",)),
        E("lookalike_domain_sender", ("snd:billing@northvvind-traders.example",),
          ("lookalike_domain", "payment_lure"), ("lookalike_domain_sender",)),
        E("own_domain_spoof", (_own("it-helpdesk"),), ("own_domain_spoof",), ("own_domain_spoof",)),
        E("thread_hijack_lure", (PLANTED,), ("thread_claim", "payment_lure"), ("thread_hijack_lure",)),
        E("threat_list_hit", (f"snd:invoice@{THREAT_DOMAIN}",), ("threat_list",), ("threat_list_hit",)),
        E("filter_evasion_retry", ("snd:billing@ledger-remit.example",),
          ("delivered_after_block", "payment_lure"), ("filter_evasion_retry",), min_verdict=LM),
        E("snowshoe_campaign", (PLANTED,), ("distributed_template", "credential_lure"), ("snowshoe_campaign",),
          ("CLUSTER", "CAMPAIGN"), min_verdict=LM,
          campaign={"min_entities": 15, "min_domains": 15, "min_networks": 15}),
        E("recipient_harvest", (PLANTED,), ("recipient_harvest", "delivery_failures"), ("recipient_harvest",)),
        E("bec_payment_lure", (f"snd:{VIPS[0]}@gmail.com",), ("vip_lookalike", "payment_lure"),
          ("bec_payment_lure",)),
        E("engaged_with_lure", (_own(PAYER),), ("reply_to_suspect",), ("engaged_with_lure",),
          kill_chain={"full_chain": False, "stages": ["delivery", "engagement"],
                      "missing": ["internal_spread"]}),
        E("payroll_diversion", ("snd:carla.moreau.home@outlook.com",), ("payment_lure",), ("payroll_diversion",)),
        E("vendor_account_compromise", (snd(VENDOR),), ("novel_source_net", "payment_lure"),
          ("vendor_account_compromise",)),
        E("compromised_mailbox_outbound", (_own(HIJACKED),), ("recipient_fanout", "novel_source_net", "volume_spike"),
          ("compromised_mailbox_outbound",), min_verdict=LM),
        E("internal_phish_spread", (_own(SPREADER),), ("internal_spread", "credential_lure"),
          ("internal_phish_spread",)),
        E("auto_forward_exfil", (_own(FORWARDER),), ("external_forwarding",), ("auto_forward_exfil",)),
        E("bulk_external_exfil", (_own(LEAVER),), ("large_external_send",), ("bulk_external_exfil",)),
        E("mail_bomb", (f"rcp:{BOMBED}@{OWN}",), ("inbound_flood",), ("mail_bomb",)),
        E("full_kill_chain", ("snd:info@cont0so.example", "snd:service.desk@cont0so.example",
                              "dom:cont0so.example", _own(VICTIM)),
          ("recipient_harvest", "lookalike_domain", "credential_lure", "delivered_after_block",
           "reply_to_suspect", "novel_source_net", "internal_spread", "recipient_fanout"),
          ("lookalike_domain_sender",), min_verdict=LM, campaign={"min_entities": 2},
          kill_chain={"full_chain": True, "stages": ["recon", "attempt", "delivery", "engagement",
                                                     "account_misuse", "internal_spread", "exfil_or_fraud"]}),
        E("polymorphic_lure", ("snd:notice@staff-desk-portal.example",), ("polymorphic_lure", "credential_lure"),
          ("adaptive_phish",), max_verdict=SUS),
        E("adaptive_group", (PLANTED,), ("adaptive_retry", "payment_lure"), ("adaptive_phish",), ("CAMPAIGN",),
          min_verdict=LM, campaign={"min_entities": 3, "min_domains": 3, "min_networks": 3}),
        E("slow_varied_lure", ("snd:desk@meridian-papers.example",), min_verdict=BENIGN_V, require_flag=False),
        E("unsolicited_bulk", ("snd:hello@brightleads-webinars.example",), ("recipient_fanout",),
          ("unsolicited_bulk",), max_verdict=SUS),
        E("backscatter", ("snd:<>",), ("bounce_flood",), ("backscatter",), min_verdict=BENIGN_V, max_verdict=SUS),
        E("misconfigured_sender", (_own("erp-batch"),), ("delivery_failures",), ("misconfigured_sender",),
          min_verdict=BENIGN_V, max_verdict=SUS),
    )
    benign = (
        _harmless("marketing_blast", _own("marketing"), not_patterns=ATTACK_SELF),
        _harmless("payroll_run", _own("payroll"), not_patterns=ATTACK_SELF),
        _harmless("all_staff_mail", _own("internal.comms"), not_patterns=ATTACK_SELF),
        _harmless("large_usual_send", _own("design.studio"), not_patterns=("bulk_external_exfil",)),
        _harmless("password_reset_notifier", "snd:notify@identityhub.example",
                  not_patterns=("credential_phish", "phishing_blast")),
        _harmless("new_supplier", PLANTED, max_verdict=SUS),
        _harmless("sales_outreach", "snd:jonas@dockflow-software.example", not_patterns=("adaptive_phish",)),
        _harmless("varied_titles", "snd:stories@freightletter.example", not_patterns=("adaptive_phish",)),
        _harmless("code_hosting", "snd:notifications@codeforge.example", not_patterns=("adaptive_phish",)),
        _harmless("new_ticket_system", "snd:support@helpdeskly.example", not_patterns=("adaptive_phish",)),
        _harmless("personal_marketing", "snd:hello@giftbox-club.example", max_verdict=SUS, not_patterns=("adaptive_phish",)),
        # `delivered_after_block` beside a payment lure judges this hard; the new signals must not add to it
        _harmless("resent_invoice", PLANTED, max_verdict=LM, not_patterns=("adaptive_phish",)),
        # a known false alarm: a payment theme in many wordings, delivered in full, looks the same as a lure
        _harmless("payments_outreach", "snd:mila@clearledger-tools.example", max_verdict=SUS),
        # its people; the domain as a whole is suspicious (3) for the bank details in a subject, as before
        _harmless("new_partner_firm", *(snd(f"{n}@harbour-advisers.example") for n in FIRST[:10]), not_patterns=("adaptive_phish",)),
        _harmless("supplier_after_spam", "snd:office@shelfworks-joinery.example", not_patterns=("adaptive_phish",)),
        _harmless("travelling_employee", _own(TRAVELLER), max_verdict=SUS, not_patterns=ATTACK_SELF),
        _harmless("phishing_simulation", f"snd:awareness@{SIMULATOR}", suppressed=True),
        _harmless("vanished_newsletter", f"snd:desk@{BULLETIN}", vanished=True),
    )
    return scen, benign


SCENARIOS, BENIGN = expectations()

# Top pattern expected on at least 80 % of each ordinary group's live sessions.
GROUP_PATTERNS = {
    "people": ["person_to_person"],
    "newsletters": ["newsletter"],
    "notifiers": ["automated_notifier", "transactional_mail"],
    "reports": ["scheduled_report", "automated_notifier"],
}


def config_overlay() -> dict:
    """The Config fields the synthetic tenant needs (written to config.json)."""
    return {"own_domains": [OWN, ORG], "partner_domains": list(KEY_PARTNERS), "vips": list(VIPS),
            "known_senders": [SIMULATOR], "threat_senders": [THREAT_DOMAIN]}


# ------------------------------------------------------------------------------ generate
def _groups(pop: Population) -> dict[str, list[str]]:
    letters = [s.format("#") for s, *_ in pop.newsletters]
    return {
        "people": sorted(snd(p) for p in pop.crowd),
        "newsletters": sorted(map(snd, letters)),
        "notifiers": sorted((snd("tickets@litware.example"), snd("no-reply@proseware.example"),
                             _own("it-support"), _own("scanner"), snd("notify@identityhub.example"))),
        "reports": [_own("backup")],
    }


def generate(out_dir: str | Path, seed: int = 7, days: int = 10) -> dict[str, Path]:
    """Writes baseline.jsonl (`days` days), live.jsonl (2026-12-14), config.json (a Config
    overlay) and expected.json; returns their paths. The same seed gives byte-identical files.
    Expectations assume the default ten days: a shorter baseline has too little history."""
    if not 1 <= days <= 60:
        raise ValueError("days must be between 1 and 60")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    pop = Population(rng)
    live = LIVE_DAY.timestamp()

    base = Estate(Writer(random.Random(rng.getrandbits(64))))
    pop.rng = base.rng
    for d in range(days):
        ordinary_day(base, pop, live - (days - d) * DAY)
    friday = live - 3 * DAY
    base.send(friday + 14 * HOUR, f"{BUYER}@{OWN}", f"sales@{pop.new_supplier}",
              "Request for quotation: loading ramps", ip=pop.by_name[BUYER].ip(base.rng))

    now = Estate(Writer(random.Random(rng.getrandbits(64))))
    pop.rng = now.rng
    pop.by_name[TRAVELLER].away_ip = "198.19.14.52"
    ordinary_day(now, pop, live, live=True)
    _plant_live(now, pop, live)

    paths = {"baseline": base.w.write(out / "baseline.jsonl"), "live": now.w.write(out / "live.jsonl")}

    planted = {k: sorted(v) for k, v in now.planted.items()}
    planted["travelling_employee"] = [_own(TRAVELLER)]
    planted["password_reset_notifier"] = [snd("notify@identityhub.example")]
    planted["mail_bomb"].append(f"rcp:{BOMBED}@{OWN}")

    def entry(e: Expectation) -> dict:
        d = asdict(e)
        mine = planted.get(e.name, [])
        d["planted"] = mine
        d["entities"] = [x for ent in e.entities for x in (mine if ent == PLANTED else [ent])]
        return d

    expected = {
        "seed": seed, "days": days, "live_day": LIVE_DAY.date().isoformat(),
        "scenarios": [entry(e) for e in SCENARIOS], "benign": [entry(e) for e in BENIGN],
        "planted": sorted({x for v in planted.values() for x in v}),
        "touched": sorted(now.touched), "noise": sorted(pop.noise),
        "patterns": GROUP_PATTERNS, "groups": _groups(pop),
        "counts": {"baseline_rows": len(base.w.rows), "live_rows": len(now.w.rows)}}
    for name, obj in (("config", config_overlay()), ("expected", expected)):
        paths[name] = out / f"{name}.json"
        paths[name].write_text(json.dumps(obj, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return paths
