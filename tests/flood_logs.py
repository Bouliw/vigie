"""SYNTHETIC auth.log files for the tests of grouped alert cards: SSH brute forces from
many addresses, one burst after another, as someone who wants to bury one alert under
others would write them. Addresses come from the IPv4 documentation ranges (RFC 5737).

"SSH Brute Force" fires once per 10 failed logins from one address.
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
