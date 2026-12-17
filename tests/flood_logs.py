"""SYNTHETIC auth.log files for the tests of grouped alert cards: SSH brute forces from
many addresses, one burst after another, and accounts made one after another on one
host, as someone who wants to bury one alert under others would write them. Addresses
come from the IPv4 documentation ranges (RFC 5737).

"SSH Brute Force" fires once per 10 failed logins from one address (a correlation);
"Local User Account Created" once per account (a rule on single events).
"""

from datetime import datetime, timedelta

ATTACKER = "203.0.113.66"
START = datetime(2024, 3, 10, 1, 0, 0)


def decoy(index: int) -> str:
    return f"198.51.100.{10 + index}"


def flood(*, decoys: int, alerts: int, attacker_alerts: int, attacker_after: int) -> str:
    """An auth.log in which ``decoys`` addresses each raise ``alerts`` brute force alerts,
    and ``ATTACKER`` raises ``attacker_alerts`` after the first ``attacker_after`` decoys."""
    bursts = [(decoy(index), alerts) for index in range(decoys)]
    bursts.insert(attacker_after, (ATTACKER, attacker_alerts))
    lines, when, port = [], START, 4000
    for address, count in bursts:
        for _ in range(count * 10):
            lines.append(
                f"{when:%b} {when.day:2d} {when:%H:%M:%S} web01 sshd[1]: "
                f"Failed password for root from {address} port {port} ssh2\n"
            )
            when += timedelta(seconds=1)
            port += 1
        when += timedelta(minutes=5)
    return "".join(lines)


def buried() -> str:
    """The flood of the review: 25 addresses with 30 alerts each, and the attacker's one
    burst among them. When the cards went to the busiest sources only, it had none."""
    return flood(decoys=25, alerts=30, attacker_alerts=1, attacker_after=12)


def lost_in_the_middle() -> str:
    """31 sources with 2 alerts each: the attacker's comes 22nd, where none of the picks
    (the busiest, the latest, the earliest, the quietest) reach with 25 cards."""
    return flood(decoys=30, alerts=2, attacker_alerts=2, attacker_after=21)


def new_users(count: int = 5001, needle_at: int = 2500, host: str = "web01") -> str:
    """An auth.log of ``count`` accounts made by useradd on one host, a minute apart: the
    rule matches single events, and its alerts share one source. Account ``needle_at``
    is the one that matters, ``backdoor``, among service accounts. With 5,001 lines, its
    alert is the one in the middle, which a capped timeline leaves out too."""
    lines, when = [], START
    for index in range(count):
        name = "backdoor" if index == needle_at else f"svc{index:03d}"
        uid = 2000 + index
        lines.append(
            f"{when:%b} {when.day:2d} {when:%H:%M:%S} {host} useradd[1422]: new user: "
            f"name={name}, UID={uid}, GID={uid}, home=/srv/{name}, shell=/bin/bash, "
            "from=/dev/pts/1\n"
        )
        when += timedelta(minutes=1)
    return "".join(lines)


def useradd(when: datetime, host: str, name: str, uid: int) -> str:
    return (
        f"{when:%b} {when.day:2d} {when:%H:%M:%S} {host} useradd[1422]: new user: "
        f"name={name}, UID={uid}, GID={uid}, home=/srv/{name}, shell=/bin/bash, "
        "from=/dev/pts/1\n"
    )


def past_the_listed_sources(regular: int = 5030, needle_at: int = 13) -> str:
    """Accounts made on more hosts than a rule's list of sources keeps (5,000), a second
    apart: ``regular`` hosts with two each, 7 busy hosts with three each in the middle
    of them, which take cards there, and web01, the ``needle_at``-th host, whose second
    account is ``backdoor``. The list keeps more than 5,000 sources, so its 10,000 lines
    give fewer than two to each source."""
    lines, when, uid = [], START, 2000

    def add(host: str, name: str | None = None) -> None:
        nonlocal when, uid
        lines.append(useradd(when, host, name or f"svc{uid}", uid))
        when += timedelta(seconds=1)
        uid += 1

    for index in range(regular):
        if index == needle_at:
            add("web01")
            add("web01", "backdoor")
            continue
        if index == regular // 2:
            for busy in range(7):
                for _ in range(3):
                    add(f"busy{busy:02d}")
        add(f"h{index:05d}")
        add(f"h{index:05d}")
    return "".join(lines)


def decoys_take_every_card(busy: int = 5) -> str:
    """Accounts made on 27 hosts, ten seconds apart, so that decoys take all 25 cards of the
    rule: 12 hosts with one account each, then 4 busy hosts with ``busy`` each, then web01
    with two, the second one ``backdoor``, then 3 more busy hosts, then 7 hosts with one
    each. The cards go to the 7 busiest, the 6 last active and the 12 first active (which
    are also the quietest): web01 has none, and with ``busy=850`` a timeline of 5,000
    events leaves its alerts out too."""
    lines, when, uid = [], START, 2000

    def add(host: str, name: str | None = None) -> None:
        nonlocal when, uid
        lines.append(useradd(when, host, name or f"svc{uid}", uid))
        when += timedelta(seconds=10)
        uid += 1

    for index in range(12):
        add(f"early{index:02d}")
    for index in range(7):
        if index == 4:
            add("web01")
            add("web01", "backdoor")
        for _ in range(busy):
            add(f"busy{index:02d}")
    for index in range(7):
        add(f"late{index:02d}")
    return "".join(lines)
