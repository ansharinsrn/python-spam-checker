#!/usr/bin/env python3
"""Check IP range against spam blacklists (RBL/DNSBL)."""

import argparse
import ipaddress
import socket
import sys
import concurrent.futures
from dataclasses import dataclass, field

DNSBL_LIST = [
    ("zen.spamhaus.org",                 "Spamhaus ZEN"),
    ("bl.spamcop.net",                   "SpamCop"),
    ("b.barracudacentral.org",           "Barracuda"),
    ("dnsbl.sorbs.net",                  "SORBS"),
    ("dnsbl-1.uceprotect.net",           "UCEProtect L1"),
    ("dnsbl-2.uceprotect.net",           "UCEProtect L2"),
    ("dnsbl-3.uceprotect.net",           "UCEProtect L3"),
    ("ix.dnsbl.manitu.net",              "Manitu"),
    ("dnsbl.dronebl.org",                "DroneBL"),
    ("combined.abuse.ch",                "Abuse.ch"),
    ("bl.mailspike.net",                 "MAILSPIKE BL"),
    ("z.mailspike.net",                  "MAILSPIKE Z"),
    ("psbl.surriel.com",                 "PSBL"),
    ("all.s5h.net",                      "s5h.net"),
    ("spam.rats-dnsbl.com",              "RATS Spam"),
    ("dyna.rats-dnsbl.com",              "RATS Dyna"),
    ("noptr.rats-dnsbl.com",             "RATS NoPtr"),
    ("0spam.fusionzero.com",             "0SPAM"),
    ("rbl.0spam.fusionzero.com",         "0SPAM RBL"),
    ("spam.dnsbl.anonmails.de",          "Anonmails DNSBL"),
    ("ips.backscatterer.org",            "BACKSCATTERER"),
    ("bl.blocklist.de",                  "BLOCKLIST.DE"),
    ("v4.fullbogons.cymru.com",          "CYMRU BOGONS"),
    ("torexit.dan.me.uk",                "DAN TOREXIT"),
    ("dnsbl.fabelsources.de",            "FABELSOURCES"),
    ("hil.habeas.com",                   "HIL"),
    ("hil2.habeas.com",                  "HIL2"),
    ("hostkarma.junkemailfilter.com",    "Hostkarma Black"),
    ("dnsbl.ibm.com",                    "IBM DNS Blacklist"),
    ("forbidden.icm.edu.pl",             "ICMFORBIDDEN"),
    ("spamrbl.imp.ch",                   "IMP SPAM"),
    ("wormrbl.imp.ch",                   "IMP WORM"),
    ("rbl.interserver.net",              "INTERSERVER"),
    ("bl.jippg.org",                     "JIPPG"),
    ("bl.kempt.net",                     "KEMPTBL"),
    ("ubl.lashback.com",                 "LASHBACK"),
    ("phishing.rbl.msrbl.net",           "MSRBL Phishing"),
    ("spam.rbl.msrbl.net",               "MSRBL Spam"),
    ("relays.nether.net",                "NETHERRELAYS"),
    ("unsure.nether.net",                "NETHERUNSURE"),
    ("bl.nordspam.com",                  "Nordspam BL"),
    ("nosolicitado.org",                 "NoSolicitado"),
    ("dnsbl.rbl.jp",                     "RBL JP"),
    ("dnsbl.schulte.org",                "SCHULTE"),
    ("backscatter.spameatingmonkey.net", "SEM BACKSCATTER"),
    ("bl.spameatingmonkey.net",          "SEM BLACK"),
    ("dnsbl.spfbl.net",                  "SPFBL DNSBL"),
    ("bl.suomispam.net",                 "Suomispam BL"),
    ("reputation.suomispam.net",         "Suomispam Reputation"),
    ("dnsbl.swinog.ch",                  "SWINOG"),
    ("rbl.triumf.ca",                    "TRIUMF"),
    ("truncate.gbudb.net",               "TRUNCATE"),
    ("blacklist.woody.ch",               "Woodys SMTP BL"),
    ("dnsbl.zapbl.net",                  "ZapBL"),
    ("dnsbl.drMX.info",                  "DRMX"),
    ("dnsbl.calivent.com",               "CALIVENT"),
]

@dataclass
class Result:
    ip: str
    listed: list[str] = field(default_factory=list)

    @property
    def clean(self):
        return len(self.listed) == 0


def reverse_ip(ip: str) -> str:
    return ".".join(reversed(ip.split(".")))


def check_dnsbl(ip: str, dnsbl: str) -> bool:
    query = f"{reverse_ip(ip)}.{dnsbl}"
    try:
        socket.getaddrinfo(query, None)
        return True
    except socket.gaierror:
        return False


def check_ip(ip: str, dnsbls=DNSBL_LIST) -> Result:
    result = Result(ip=ip)
    for dnsbl, label in dnsbls:
        if check_dnsbl(ip, dnsbl):
            result.listed.append(label)
    return result


def parse_target(target: str) -> list[str]:
    """Parse single IP, CIDR range, or dash range (e.g. 1.2.3.1-254)."""
    if "-" in target and "/" not in target:
        base, end = target.rsplit(".", 1)
        start_last, end_last = end.split("-")
        return [f"{base}.{i}" for i in range(int(start_last), int(end_last) + 1)]
    try:
        net = ipaddress.ip_network(target, strict=False)
        return [str(ip) for ip in net.hosts()] or [str(net.network_address)]
    except ValueError:
        return [target]


def main():
    parser = argparse.ArgumentParser(
        description="Check IP/range against spam blacklists",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s 1.2.3.4
  %(prog)s 192.168.1.0/24
  %(prog)s 10.0.0.1-10
  %(prog)s 1.2.3.4 5.6.7.8 --workers 20
  %(prog)s 192.168.1.0/28 --listed-only
  %(prog)s 1.2.3.4 --blacklists zen.spamhaus.org bl.spamcop.net
""",
    )
    parser.add_argument("targets", nargs="+", help="IP, CIDR, or dash range")
    parser.add_argument("-w", "--workers", type=int, default=10, help="Parallel workers (default: 10)")
    parser.add_argument("-l", "--listed-only", action="store_true", help="Show only blacklisted IPs")
    parser.add_argument("--blacklists", nargs="+", metavar="DNSBL",
                        help="Custom DNSBL hostnames (overrides default list)")
    args = parser.parse_args()

    dnsbls = [(d, d) for d in args.blacklists] if args.blacklists else DNSBL_LIST

    # Expand all targets
    ips = []
    for t in args.targets:
        ips.extend(parse_target(t))

    total = len(ips)
    print(f"Checking {total} IP(s) against {len(dnsbls)} blacklist(s)...\n")

    listed_count = 0
    done = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(check_ip, ip, dnsbls): ip for ip in ips}
        for future in concurrent.futures.as_completed(futures):
            done += 1
            result = future.result()
            if not result.clean:
                listed_count += 1
                print(f"[LISTED] {result.ip}")
                for bl in result.listed:
                    print(f"         -> {bl}")
            elif not args.listed_only:
                print(f"[CLEAN ] {result.ip}")

            # Progress to stderr
            print(f"\rProgress: {done}/{total}", end="", file=sys.stderr, flush=True)

    print(f"\n\nDone. {listed_count}/{total} IP(s) listed.", file=sys.stderr)

    return 1 if listed_count > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
