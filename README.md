# cldap_ping.py

True cLDAP (UDP) LDAP Ping username enumerator + rootDSE recon.

Two modes:
1. **Username enumeration** via UDP LDAP Ping (true cLDAP, no TCP connection).
2. **Anonymous rootDSE recon** via TCP (domain / forest / DC info, no credentials).

Detection-research companion for *"From Code to Coverage, Part 6: What netlogon.log Sees That Event 1644 Never Will."*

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
  │  DC NetBIOS Name              BADABING
  │  AD Site                      Default-First-Site-Name
  │  Domain Functional Level      Windows Server 2025 (10)
  │  Global Catalog Ready         TRUE
  └───────────────────────────────────────────────────────

  [!] Detection note: rootDSE query uses TCP — Event 5156 fires.
      netlogon.log does NOT fire (this is regular LDAP, not an LDAP Ping).

[*] Phase 2: UDP cLDAP Ping enumeration — 10.0.1.10:389
    Transport: UDP (SOCK_DGRAM) — no TCP connection established
    Detection: netlogon.log WILL capture | Event 5156 does NOT fire for the UDP cLDAP datagram (lab-confirmed)
    Usernames: 5

  miss     administrator                  [Sam User Unknown Ex] 2.0ms
  VALID    tony.soprano                   [Sam Logon Response Ex] 1.5ms
  miss     junior.soprano                 [Sam User Unknown Ex] 1.7ms
  VALID    carmela.soprano                [Sam Logon Response Ex] 1.4ms
  miss     nonexistent.user1              [Sam User Unknown Ex] 1.5ms

[*] Done — 2 valid / 3 unknown / 0 timeout (5 total)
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

Author: Andrew Schwartz (@4ndr3w6S)

## License

MIT, see [LICENSE](LICENSE).
