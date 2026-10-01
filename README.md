# cldap_ping.py

True cLDAP (UDP) LDAP Ping username enumerator + rootDSE recon.

Two modes:
1. **Username enumeration** via UDP LDAP Ping (true cLDAP, no TCP connection).
2. **Anonymous rootDSE recon** via TCP (domain / forest / DC info, no credentials).

**There is no `--udp`/`--tcp` flag — the transport is fixed by the mode, not chosen by the user.** Username enumeration (`-u` / `-f`) always goes over UDP (`socket.SOCK_DGRAM`); the `--recon` rootDSE lookup always goes over TCP (`socket.SOCK_STREAM`, a real anonymous LDAPv3 bind). Run both together (`--recon -f ...`) and the recon runs first on TCP, then each name is pinged on UDP. `-p/--port` sets the UDP ping port and `--recon-port` the TCP recon port (both default 389). This split is deliberate: the UDP ping is what keeps enumeration out of Event 5156, so exposing a flag to send it over TCP would defeat the tool's whole point.

Detection-research companion for [*From Code to Coverage, Part 6: What netlogon.log Sees That Event 1644 Never Will*](https://www.huntress.com/blog/ldap-active-directory-detection-part-six).

## Expected detection behaviour

| Mode | Event 1644 | Event 5156 | netlogon.log |
|------|:----------:|:----------:|:------------:|
| `--recon` (TCP) | ❌ | ✅ | ❌ |
| UDP enum (this tool) | ❌ | ❌ | ✅ |
| ldapnomnom (TCP) | ❌ | ✅ | ✅ |

Lab-confirmed in Part 6: the inbound cLDAP UDP datagram produces **no** Event 5156 (the DC answers it in Netlogon, so the WFP ALE accept path a TCP connection traverses is never hit), and Event 1644 never fires because the ping never reaches the LDAP search engine. `netlogon.log` records every query. The `--recon` rootDSE lookup is ordinary TCP LDAP, so it leaves a 5156 but no `netlogon.log` entry.

## Usage

```bash
python3 cldap_ping.py -t 10.0.1.10 --recon
python3 cldap_ping.py -t 10.0.1.10 -u tony.soprano
python3 cldap_ping.py -t 10.0.1.10 -f usernames.txt
python3 cldap_ping.py -t 10.0.1.10 --recon -f usernames.txt --output valid.txt
```

## Sample output

```
$ python3 cldap_ping.py --recon -t 10.0.1.10 -f usernames.txt
[*] Phase 1: Anonymous rootDSE recon — 10.0.1.10:389 (TCP)
    Detection: Event 5156 WILL fire | netlogon.log will NOT

  ┌─ rootDSE Recon — 10.0.1.10 ───────────────────────────────────
  │  DC Hostname                  BADABING.newjersey.sopranos.local
  │  Domain                       DC=newjersey,DC=sopranos,DC=local
  │  Forest Root                  DC=newjersey,DC=sopranos,DC=local
  │  Configuration NC             CN=Configuration,DC=newjersey,DC=sopranos,DC=local
  │  DC Service Name              CN=NTDS Settings,CN=BADABING,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=newjersey,DC=sopranos,DC=local
  │  Kerberos SPN                 newjersey.sopranos.local:badabing$@NEWJERSEY.SOPRANOS.LOCAL
  │  DC NetBIOS Name              BADABING
  │  AD Site                      Default-First-Site-Name
  │  Naming Contexts              DC=newjersey,DC=sopranos,DC=local
  │                               CN=Configuration,DC=newjersey,DC=sopranos,DC=local
  │                               CN=Schema,CN=Configuration,DC=newjersey,DC=sopranos,DC=local
  │                               DC=DomainDnsZones,DC=newjersey,DC=sopranos,DC=local
  │                               DC=ForestDnsZones,DC=newjersey,DC=sopranos,DC=local
  │  Domain Functional Level      Windows Server 2025 (10)
  │  Forest Functional Level      Windows Server 2025 (10)
  │  DC Functional Level          Windows Server 2025 (10)
  │  DC Current Time              2026-09-29 19:44:58 UTC
  │  LDAP Versions                3, 2
  │  SASL Mechanisms              GSSAPI, GSS-SPNEGO, EXTERNAL, DIGEST-MD5
  │  Global Catalog Ready         TRUE
  │  AD Synchronized              TRUE
  │  Highest Committed USN        240876
  └───────────────────────────────────────────────────────

  [!] Detection note: rootDSE query uses TCP — Event 5156 fires.
      netlogon.log does NOT fire (this is regular LDAP, not an LDAP Ping).

[*] Phase 2: UDP cLDAP Ping enumeration — 10.0.1.10:389
    Transport: UDP (SOCK_DGRAM) — no TCP connection established
    Detection: netlogon.log WILL capture | Event 5156 does NOT fire for the UDP cLDAP datagram (lab-confirmed)
    Domain:    newjersey.sopranos.local
    Usernames: 10

  miss     administrator                  [Sam User Unknown Ex] 2.1ms
  VALID    tony.soprano                   [Sam Logon Response Ex] 1.6ms
  miss     junior.soprano                 [Sam User Unknown Ex] 1.8ms
  VALID    carmela.soprano                [Sam Logon Response Ex] 1.4ms
  miss     christopher.moltisanti         [Sam User Unknown Ex] 1.5ms
  VALID    paulie.gualtieri               [Sam Logon Response Ex] 1.5ms
  VALID    silvio.dante                   [Sam Logon Response Ex] 1.3ms
  miss     bobby.baccalieri               [Sam User Unknown Ex] 2.4ms
  miss     nonexistent.user1              [Sam User Unknown Ex] 1.3ms
  miss     definitely.not.real            [Sam User Unknown Ex] 1.6ms

[*] Done — 4 valid / 6 unknown / 0 timeout (10 total)
```

Every `miss` above reports `Sam User Unknown Ex`. Note that a disabled account returns that same response, so a disabled-but-real name is indistinguishable from one that never existed (see [Reading the results](#reading-the-results)).

## Options

| Flag | Meaning |
|------|---------|
| `-t, --target` | DC IP or hostname (required) |
| `-u, --username` | Single username to test |
| `-f, --file` | File with one username per line |
| `--recon` | Anonymous rootDSE lookup over TCP first |
| `-p, --port` | UDP port for the LDAP Ping (default 389) |
| `--recon-port` | TCP port for the rootDSE lookup (default 389) |
| `--timeout` | Per-request timeout in seconds (default 2.0) |
| `--retries` | UDP send attempts before declaring a timeout (default 2) |
| `--delay` | Delay between requests in seconds |
| `-o, --output` | Write valid accounts to a file |
| `-q, --quiet` | Only show valid accounts and recon |
| `-v, --verbose` | Show full response detail |

## Reading the results

A **VALID** result is an enabled, normal user account (`Sam Logon Response`, opcode 19 or 23). A **miss** means "not an enabled normal user account": machine, trust, and DC accounts are excluded by the query filter (AAC = `USER_NORMAL_ACCOUNT`), and disabled accounts are dropped a step later by the account-enabled check. A disabled account and a name that never existed both return `Sam User Unknown Ex` (opcode 25), so the two are indistinguishable on the wire. A **PAUSE** result means the DC is rate-limiting: re-run those names with a larger `--delay`, since a PAUSE is not a verdict on the account.

## Defensive note: honey accounts

Because this tool queries every name in the wordlist, a honeytoken user (a decoy account that no legitimate process ever queries) is a high-fidelity tripwire. Any LDAP Ping naming that account is almost certainly enumeration, and the DC records the query in `netlogon.log` whether the decoy is enabled or disabled (for the TCP variants, Event 5156 also attributes the source IP). The catch, as the post notes, is that this only fires if the decoy is in the attacker's wordlist, so seed decoy names that realistic wordlists and tools would include.

Author: Andrew Schwartz (@4ndr3w6S)

## License

MIT, see [LICENSE](LICENSE).
