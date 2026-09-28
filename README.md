# cldap_ping.py

True cLDAP (UDP) LDAP Ping username enumerator + rootDSE recon.

Two modes:
1. **Username enumeration** via UDP LDAP Ping (true cLDAP — no TCP connection).
2. **Anonymous rootDSE recon** via TCP (domain / forest / DC info, no credentials).

Detection-research companion for *"From Code to Coverage, Part 6: What netlogon.log Sees That Event 1644 Never Will."*

## Expected detection behaviour

| Mode | Event 1644 | Event 5156 | netlogon.log |
|------|:----------:|:----------:|:------------:|
| `--recon` (TCP) | ❌ | ✅ | ❌ |
| UDP enum (this tool) | ❌ | ❌ | ✅ |
| ldapnomnom (TCP) | ❌ | ✅ | ✅ |

## Usage

```bash
python3 cldap_ping.py -t 10.0.1.10 --recon
python3 cldap_ping.py -t 10.0.1.10 -u tony.soprano
python3 cldap_ping.py -t 10.0.1.10 -f usernames.txt
python3 cldap_ping.py -t 10.0.1.10 --recon -f usernames.txt --output valid.txt
```

Author: Andrew Schwartz (@4ndr3w6S)

## License

MIT — see [LICENSE](LICENSE).
