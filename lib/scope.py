#!/usr/bin/env python3
"""Engagement scope: parse the scope file and decide whether a target is allowed.

Fails closed: an unreadable or malformed file authorizes nothing.

Usage:
    scope.py validate FILE
    scope.py check    FILE TARGET            active scanning (resolves DNS)
    scope.py check    FILE DOMAIN --passive  passive lookups (name match only)
    scope.py get      FILE KEY               print one directive
    scope.py excludes FILE TARGET            comma-separated exclusions
    scope.py filter   FILE --dropped PATH    keep in-scope names from stdin
    scope.py meta     FILE                   engagement metadata as JSON

Exit codes: 0 allowed, 2 invalid file/usage, 3 out of scope, 4 third-party host.
"""
import ipaddress
import json
import re
import socket
import sys

OK, INVALID, OUT_OF_SCOPE, THIRD_PARTY = 0, 2, 3, 4

DIRECTIVES = ("engagement", "authorized-by", "window", "max-rate", "third-party-ok")
_DIRECTIVE_RE = re.compile(r"^([a-z][a-z-]*)\s*:\s+(.*)$", re.IGNORECASE)
_NAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?"
    r"(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?)*$"
)
_WINDOW_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)$")

# Suffixes of CNAME / reverse-DNS names that belong to a hosting provider or CDN.
PROVIDER_SUFFIXES = {
    "amazonaws.com": "AWS", "cloudfront.net": "AWS CloudFront",
    "awsglobalaccelerator.com": "AWS", "elasticbeanstalk.com": "AWS",
    "googleusercontent.com": "Google Cloud", "1e100.net": "Google",
    "appspot.com": "Google Cloud", "ghs.googlehosted.com": "Google",
    "cloudapp.net": "Azure", "cloudapp.azure.com": "Azure",
    "azurewebsites.net": "Azure", "azureedge.net": "Azure CDN",
    "azurefd.net": "Azure Front Door", "trafficmanager.net": "Azure",
    "core.windows.net": "Azure Storage",
    "akamaiedge.net": "Akamai", "akamai.net": "Akamai", "edgekey.net": "Akamai",
    "edgesuite.net": "Akamai", "akamaitechnologies.com": "Akamai",
    "fastly.net": "Fastly", "cdn.cloudflare.net": "Cloudflare",
    "github.io": "GitHub Pages", "gitlab.io": "GitLab Pages",
    "herokuapp.com": "Heroku", "herokudns.com": "Heroku",
    "netlify.app": "Netlify", "vercel-dns.com": "Vercel", "vercel.app": "Vercel",
    "myshopify.com": "Shopify", "wpengine.com": "WP Engine",
    "squarespace.com": "Squarespace", "wixdns.net": "Wix",
    "zendesk.com": "Zendesk", "hubspot.net": "HubSpot",
}

# CDN edges have no telling reverse DNS, so match their published ranges.
PROVIDER_NETWORKS = {
    "Cloudflare": (
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32",
        "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
        "2a06:98c0::/29", "2c0f:f248::/32",
    ),
    "Fastly": ("151.101.0.0/16", "199.232.0.0/16", "146.75.0.0/17", "2a04:4e42::/32"),
}


class ScopeError(ValueError):
    """The scope file is unusable."""


def _name(value):
    name = value.strip().lower().rstrip(".")
    if not _NAME_RE.match(name) or re.match(r"^[0-9.]+$", name):
        raise ScopeError("invalid host name or address: %r" % value)
    return name


class Scope:
    """Parsed rules. Deny always wins over allow."""

    def __init__(self):
        self.meta = {}
        self.third_party_ok = set()
        self.allow_nets, self.deny_nets = [], []
        self.allow_names, self.deny_names = set(), set()
        self.allow_wild, self.deny_wild = set(), set()

    @classmethod
    def parse(cls, text):
        scope = cls()
        for number, raw in enumerate(text.splitlines(), 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                scope._line(line)
            except ScopeError as exc:
                raise ScopeError("line %d: %s" % (number, exc)) from None
        if not (scope.allow_nets or scope.allow_names or scope.allow_wild):
            raise ScopeError("no authorized target listed")
        return scope

    def _line(self, line):
        directive = _DIRECTIVE_RE.match(line)
        if directive:
            self._directive(directive.group(1).lower(), directive.group(2).strip())
            return
        deny = line.startswith("!")
        rule = line[1:].strip() if deny else line
        try:
            net = ipaddress.ip_network(rule, strict=False)
        except ValueError:
            net = None
        if net is not None:
            if not deny and net.prefixlen < (8 if net.version == 4 else 32):
                raise ScopeError("range too broad to be an engagement scope: %s" % rule)
            (self.deny_nets if deny else self.allow_nets).append(net)
        elif rule.startswith("*."):
            base = _name(rule[2:])
            if not deny and "." not in base:
                raise ScopeError("wildcard too broad: %s" % rule)
            (self.deny_wild if deny else self.allow_wild).add(base)
        else:
            (self.deny_names if deny else self.allow_names).add(_name(rule))

    def _directive(self, key, value):
        if key not in DIRECTIVES:
            raise ScopeError("unknown directive %r" % key)
        if not value or not value.isprintable():
            raise ScopeError("%s needs a printable value" % key)
        if key == "third-party-ok":
            self.third_party_ok.add(_name(value))
            return
        if key in self.meta:
            raise ScopeError("duplicate directive %r" % key)
        if key == "window":
            match = _WINDOW_RE.match(value)
            if not match or match.group(1, 2) == match.group(3, 4):
                raise ScopeError("window must look like 22:00-06:00")
        if key == "max-rate" and not re.match(r"^[1-9]\d{0,5}$", value):
            raise ScopeError("max-rate must be a positive integer")
        self.meta[key] = value

    # -- matching ---------------------------------------------------------- #
    @staticmethod
    def _matches(name, names, wild):
        return name in names or any(name.endswith("." + base) for base in wild)

    def name_denied(self, name):
        return self._matches(name, self.deny_names, self.deny_wild)

    def name_allowed(self, name):
        return self._matches(name, self.allow_names, self.allow_wild)

    def net_allowed(self, net):
        same = [n for n in self.allow_nets if n.version == net.version]
        return any(net.subnet_of(n) for n in ipaddress.collapse_addresses(same))

    def denied_nets(self):
        """Excluded ranges, including the addresses of excluded host names."""
        nets = list(self.deny_nets)
        for name in sorted(self.deny_names):
            nets += [ipaddress.ip_network(a) for a in resolve(name)[0]]
        return nets

    def excludes(self, target):
        """Exclusions that fall inside a target range."""
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            return []
        hits = [d for d in self.denied_nets()
                if d.version == net.version and d.overlaps(net)]
        return [str(n) for n in ipaddress.collapse_addresses(hits)]

    def check(self, target, passive=False):
        """Return (exit code, reason)."""
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            net = None
        if net is not None:
            return self._check_net(net)
        try:
            name = _name(target)
        except ScopeError as exc:
            return OUT_OF_SCOPE, str(exc)
        if self.name_denied(name):
            return OUT_OF_SCOPE, "%s is explicitly excluded" % name
        if passive:
            if self.name_allowed(name) or name in self.allow_wild:
                return OK, "%s is in scope" % name
            return OUT_OF_SCOPE, "%s is not listed in the scope" % name
        return self._check_host(name)

    def _check_net(self, net):
        if not self.net_allowed(net):
            return OUT_OF_SCOPE, "%s is not listed in the scope" % net
        for denied in self.denied_nets():
            if denied.version == net.version and net.subnet_of(denied):
                return OUT_OF_SCOPE, "%s is explicitly excluded" % net
        return OK, "%s is in scope" % net

    def _check_host(self, name):
        addresses, aliases = resolve(name)
        nets = [ipaddress.ip_network(a) for a in addresses]
        for net in nets:
            if any(d.version == net.version and net.subnet_of(d) for d in self.deny_nets):
                return OUT_OF_SCOPE, "%s resolves to %s, which is excluded" % (name, net[0])
        by_address = bool(nets) and all(self.net_allowed(n) for n in nets)
        if not self.name_allowed(name) and not by_address:
            return OUT_OF_SCOPE, "%s is not listed in the scope" % name
        if not by_address and name not in self.third_party_ok:
            provider = third_party(addresses, [name] + aliases)
            if provider:
                return THIRD_PARTY, "%s is hosted by a third party (%s)" % (name, provider)
        return OK, "%s is in scope" % name


def resolve(name):
    """Return (addresses, aliases); both empty when the name does not resolve."""
    try:
        infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM,
                                   flags=socket.AI_CANONNAME)
    except (OSError, UnicodeError):
        return [], []
    addresses = sorted({info[4][0].split("%")[0] for info in infos})
    return addresses, sorted({info[3].lower().rstrip(".") for info in infos if info[3]})


def third_party(addresses, names):
    """Name the hosting provider / CDN behind a host, or None. Best effort."""
    names = list(names)
    for address in addresses:
        ip_addr = ipaddress.ip_address(address)
        for provider, ranges in PROVIDER_NETWORKS.items():
            if any(ip_addr in ipaddress.ip_network(r) for r in ranges):
                return provider
        try:
            names.append(socket.gethostbyaddr(address)[0].lower().rstrip("."))
        except OSError:
            pass
    for name in names:
        for suffix, provider in PROVIDER_SUFFIXES.items():
            if name == suffix or name.endswith("." + suffix):
                return provider
    return None


def load(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return Scope.parse(handle.read())
    except (OSError, UnicodeDecodeError) as exc:
        raise ScopeError("cannot read scope file: %s" % exc) from None


def _filter(scope, dropped_path):
    dropped = []
    for raw in sys.stdin:
        name = raw.strip().lower().rstrip(".")
        if not name:
            continue
        if scope.name_allowed(name) and not scope.name_denied(name):
            print(name)
        else:
            dropped.append(name)
    with open(dropped_path, "w", encoding="utf-8") as handle:
        handle.writelines(name + "\n" for name in dropped)


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return INVALID
    command, path, rest = argv[1], argv[2], argv[3:]
    try:
        scope = load(path)
    except ScopeError as exc:
        print("invalid scope: %s" % exc, file=sys.stderr)
        return INVALID
    if command == "validate":
        print("valid")
    elif command == "meta":
        print(json.dumps({"engagement": scope.meta.get("engagement"),
                          "authorized_by": scope.meta.get("authorized-by")}))
    elif command == "get" and len(rest) == 1:
        print(scope.meta.get(rest[0], ""))
    elif command == "excludes" and len(rest) == 1:
        print(",".join(scope.excludes(rest[0])))
    elif command == "filter" and len(rest) == 2 and rest[0] == "--dropped":
        _filter(scope, rest[1])
    elif command == "check" and rest and rest[1:] in ([], ["--passive"]):
        code, reason = scope.check(rest[0], passive=len(rest) == 2)
        print(reason)
        return code
    else:
        print(__doc__, file=sys.stderr)
        return INVALID
    return OK


if __name__ == "__main__":
    sys.exit(main(sys.argv))
