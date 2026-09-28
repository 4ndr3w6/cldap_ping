#!/usr/bin/env python3
"""
cldap_ping.py — True cLDAP (UDP) LDAP Ping username enumerator + rootDSE recon

Two modes:
  1. Username enumeration via UDP LDAP Ping (true cLDAP — no TCP connection)
  2. Anonymous rootDSE recon via TCP (domain/forest/DC info, no credentials)

This is the "true cLDAP" path that ldapnomnom claims to use but doesn't —
ldapnomnom actually uses TCP. The LDAP Ping in this script uses genuine UDP.

Detection research companion for:
  "From Code to Coverage, Part 6: What netlogon.log Sees That Event 1644 Never Will"

Expected detection behaviour:

  Mode            | Event 1644 | Event 5156 | netlogon.log
  ----------------|------------|------------|-------------
  --recon (TCP)   |     ❌     |     ✅     |     ❌
  enum UDP (ours) |     ❌     |     ❌     |     ✅
  ldapnomnom TCP  |     ❌     |     ✅     |     ✅

Usage:
  python3 cldap_ping.py -t 10.0.1.10 --recon
  python3 cldap_ping.py -t 10.0.1.10 -u tony.soprano
  python3 cldap_ping.py -t 10.0.1.10 -f usernames.txt
  python3 cldap_ping.py -t 10.0.1.10 --recon -f usernames.txt --output valid.txt

Author: Andrew Schwartz (@sw4mp_f0x) / Huntress
Series: From Code to Coverage - Part 6
"""

import socket
import struct
import argparse
import sys
import time
import datetime

# ── LDAP Ping response opcodes (MS-ADTS section 6.3.1.3) ─────────────────────
# These are DECIMAL values, not hex — confirmed from the official opcode table
LOGON_SAM_LOGON_RESPONSE    = 19   # 0x13 — Valid, enabled account (legacy format)
LOGON_SAM_PAUSE_RESPONSE    = 20   # 0x14 — DC paused / rate-limiting
LOGON_SAM_USER_UNKNOWN      = 21   # 0x15 — Account not found (legacy format)
LOGON_SAM_LOGON_RESPONSE_EX = 23   # 0x17 — Valid, enabled account (extended format)
LOGON_SAM_PAUSE_RESPONSE_EX = 24   # 0x18 — DC paused (extended format)
LOGON_SAM_USER_UNKNOWN_EX   = 25   # 0x19 — Account not found or disabled (extended)

VALID_OPCODES = {LOGON_SAM_LOGON_RESPONSE, LOGON_SAM_LOGON_RESPONSE_EX}


def ber_length(n):
    """Encode an integer as BER length bytes."""
    if n < 0x80:
        return bytes([n])
    elif n < 0x100:
        return bytes([0x81, n])
    elif n < 0x10000:
        return bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    else:
        raise ValueError(f"Length {n} too large for this encoder")


def ber_octet_string(s):
    """Encode a string as BER OctetString (tag 0x04)."""
    encoded = s.encode('utf-8') if isinstance(s, str) else s
    return bytes([0x04]) + ber_length(len(encoded)) + encoded


def ber_sequence(content):
    """Wrap content bytes in a BER SEQUENCE (tag 0x30)."""
    return bytes([0x30]) + ber_length(len(content)) + content


def ber_set(content):
    """Wrap content bytes in a BER SET (tag 0x31)."""
    return bytes([0x31]) + ber_length(len(content)) + content


def ber_context(tag, content):
    """Wrap content in a BER context-specific constructed tag (0xA0 | tag)."""
    return bytes([0xA0 | tag]) + ber_length(len(content)) + content


def ber_enum(value):
    """Encode an integer as BER ENUMERATED (tag 0x0A)."""
    return bytes([0x0A, 0x01, value])


def ber_integer(value):
    """Encode an integer as BER INTEGER (tag 0x02)."""
    if value < 0x80:
        return bytes([0x02, 0x01, value])
    else:
        return bytes([0x02, 0x02, (value >> 8) & 0xFF, value & 0xFF])


def build_ldap_ping(username, message_id=1):
    """
    Build a BER-encoded LDAP SearchRequest for an LDAP Ping.

    The filter is: (&(NtVer=\x06\x00\x00\x00)(AAC=\x10\x00\x00\x00)(User=<username>))

    NtVer = 0x00000006 = NETLOGON_NT_VERSION_1 | NETLOGON_NT_VERSION_5
    AAC   = 0x00000010 = DS_AVOID_SELF (don't return the queried DC as a candidate)

    Both are little-endian 4-byte values stored as LDAP OctetStrings.

    MS-ADTS section 6.3.3: LDAP Ping filter specification
    """

    # NtVer and AAC values (little-endian 4-byte)
    ntver_val = b'\x06\x00\x00\x00'   # NETLOGON_NT_VERSION_1 | NETLOGON_NT_VERSION_5
    aac_val   = b'\x10\x00\x00\x00'   # DS_AVOID_SELF

    def ber_equality_filter(attr, value):
        """Build a BER equalityMatch filter: (attr=value) — tag 0xA3."""
        attr_bytes  = attr.encode('utf-8')
        val_bytes   = value if isinstance(value, bytes) else value.encode('utf-8')
        content = (bytes([0x04]) + ber_length(len(attr_bytes)) + attr_bytes +
                   bytes([0x04]) + ber_length(len(val_bytes))  + val_bytes)
        return bytes([0xA3]) + ber_length(len(content)) + content

    # Build (&(NtVer=...)(AAC=...)(User=username))
    filter_ntver  = ber_equality_filter('NtVer', ntver_val)
    filter_aac    = ber_equality_filter('AAC', aac_val)
    filter_user   = ber_equality_filter('User', username)

    # AND filter: tag 0xA0
    and_content = filter_ntver + filter_aac + filter_user
    and_filter  = bytes([0xA0]) + ber_length(len(and_content)) + and_content

    # Attributes to request: ["NetLogon"]
    attr_netlogon = ber_octet_string('NetLogon')
    attributes    = ber_sequence(attr_netlogon)

    # SearchRequest body (tag 0x63 = Application 3, constructed)
    # baseObject="", scope=0 (base), derefAliases=0, sizeLimit=0,
    # timeLimit=0, typesOnly=False, filter, attributes
    base_dn       = ber_octet_string('')                 # baseObject = "" (rootDSE)
    scope         = ber_enum(0)                          # scope = baseObject
    deref         = ber_enum(0)                          # derefAliases = neverDerefAliases
    size_limit    = ber_integer(0)                       # sizeLimit = 0 (unlimited)
    time_limit    = ber_integer(0)                       # timeLimit = 0 (unlimited)
    types_only    = bytes([0x01, 0x01, 0x00])            # typesOnly = FALSE

    search_body = (base_dn + scope + deref + size_limit +
                   time_limit + types_only + and_filter + attributes)

    # Application tag 3, constructed: SearchRequest
    search_request = bytes([0x63]) + ber_length(len(search_body)) + search_body

    # LDAPMessage: SEQUENCE { messageID INTEGER, protocolOp SearchRequest }
    msg_id_encoded = ber_integer(message_id)
    ldap_message   = ber_sequence(msg_id_encoded + search_request)

    return ldap_message


def parse_response(data):
    """
    Parse LDAP SearchResultEntry to extract the NetLogon attribute opcode.

    The structure is:
      SEQUENCE {
        INTEGER (messageID)
        SearchResultEntry [APPLICATION 4] {
          OctetString (DN)
          SEQUENCE {                          <- AttributeList
            SEQUENCE {                        <- Attribute
              OctetString ("NetLogon")        <- attribute name
              SET {
                OctetString (<value>)         <- byte 0 is the opcode
              }
            }
          }
        }
      }

    The opcode is byte 0 of the NetLogon OctetString value.
    We must navigate the BER structure to find it — scanning blindly
    will hit 0x17 or 0x12 as BER length bytes and return false positives.
    """
    if len(data) < 14:
        return None, data

    def read_length(data, offset):
        """Read BER length at offset, return (length, next_offset)."""
        if offset >= len(data):
            return 0, offset
        b = data[offset]
        if b & 0x80:
            nb = b & 0x7F
            if nb == 0 or offset + 1 + nb > len(data):
                return 0, offset + 1
            length = int.from_bytes(data[offset+1:offset+1+nb], 'big')
            return length, offset + 1 + nb
        return b, offset + 1

    try:
        i = 0
        # Outer SEQUENCE (0x30)
        if data[i] != 0x30: return None, data
        i += 1
        _, i = read_length(data, i)

        # MessageID INTEGER (0x02)
        if data[i] != 0x02: return None, data
        i += 1
        mid_len, i = read_length(data, i)
        i += mid_len  # skip messageID value

        # SearchResultEntry APPLICATION 4 = 0x64
        if i >= len(data) or data[i] != 0x64:
            return None, data
        i += 1
        _, i = read_length(data, i)

        # DN OctetString (0x04)
        if i >= len(data) or data[i] != 0x04:
            return None, data
        i += 1
        dn_len, i = read_length(data, i)
        i += dn_len  # skip DN

        # AttributeList SEQUENCE (0x30)
        if i >= len(data) or data[i] != 0x30:
            return None, data
        i += 1
        _, i = read_length(data, i)

        # Iterate attributes looking for NetLogon
        while i < len(data):
            if data[i] != 0x30:  # each Attribute is a SEQUENCE
                break
            i += 1
            attr_len, i = read_length(data, i)
            attr_end = i + attr_len

            # Attribute name OctetString
            if i >= len(data) or data[i] != 0x04:
                i = attr_end
                continue
            i += 1
            name_len, i = read_length(data, i)
            attr_name = data[i:i+name_len]
            i += name_len

            # Attribute values SET (0x31)
            if i >= len(data) or data[i] != 0x31:
                i = attr_end
                continue
            i += 1
            set_len, i = read_length(data, i)
            set_end = i + set_len

            if attr_name == b'NetLogon' or attr_name.lower() == b'netlogon':
                # Found the NetLogon attribute — read value OctetString
                if i < set_end and data[i] == 0x04:
                    i += 1
                    val_len, i = read_length(data, i)
                    if val_len > 0 and i < len(data):
                        # Byte 0 of the value is the opcode
                        opcode = data[i]
                        return opcode, data
                return None, data

            i = attr_end  # skip to next attribute

    except (IndexError, ValueError):
        pass

    return None, data


def ldap_ping_udp(target, username, port=389, timeout=2.0, message_id=1):
    """
    Send a single cLDAP ping over UDP and return (is_valid, opcode, response_time_ms).

    Returns:
        is_valid (bool):     True if account exists and is enabled
        opcode (int|None):   Raw response opcode byte, or None on timeout
        elapsed_ms (float):  Round-trip time in milliseconds
    """
    packet = build_ldap_ping(username, message_id)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)

    try:
        t0 = time.monotonic()
        sock.sendto(packet, (target, port))
        data, _ = sock.recvfrom(4096)
        elapsed = (time.monotonic() - t0) * 1000

        opcode, _ = parse_response(data)
        is_valid = opcode in VALID_OPCODES
        return is_valid, opcode, elapsed

    except socket.timeout:
        return False, None, timeout * 1000
    finally:
        sock.close()


def opcode_name(opcode):
    names = {
        LOGON_SAM_LOGON_RESPONSE:    'Sam Logon Response',        # 19 / 0x13
        LOGON_SAM_PAUSE_RESPONSE:    'Sam Pause Response',        # 20 / 0x14
        LOGON_SAM_USER_UNKNOWN:      'Sam User Unknown',          # 21 / 0x15
        LOGON_SAM_LOGON_RESPONSE_EX: 'Sam Logon Response Ex',     # 23 / 0x17
        LOGON_SAM_PAUSE_RESPONSE_EX: 'Sam Pause Response Ex',     # 24 / 0x18
        LOGON_SAM_USER_UNKNOWN_EX:   'Sam User Unknown Ex',       # 25 / 0x19
    }
    return names.get(opcode, f'Unknown (0x{opcode:02X})') if opcode is not None else 'TIMEOUT'


# ── rootDSE recon (TCP anonymous bind) ───────────────────────────────────────

# Attributes worth pulling from rootDSE for recon
ROOTDSE_ATTRS = [
    'defaultNamingContext',       # DC=sopranos,DC=local
    'rootDomainNamingContext',     # forest root NC
    'configurationNamingContext',  # CN=Configuration,...
    'dnsHostName',                 # FQDN of this DC
    'serverName',                  # CN=NEWJERSEY,CN=Servers,...  (DC name + site)
    'ldapServiceName',             # domain:dc$@DOMAIN.LOCAL (Kerberos SPN)
    'dsServiceName',               # NTDS Settings DN
    'namingContexts',              # all NCs — reveals forest structure
    'supportedLDAPVersion',        # 2, 3
    'supportedSASLMechanisms',     # GSSAPI, GSS-SPNEGO, etc.
    'domainFunctionality',         # 0=2000 2=2003 3=2008 4=2008R2 5=2012 6=2012R2 7=2016-2022 10=2025
    'forestFunctionality',         # forest functional level
    'domainControllerFunctionality', # DC OS version indicator
    'currentTime',                 # DC clock — useful for Kerberos skew check
    'highestCommittedUSN',         # change sequence number — gauge of AD activity
    'isSynchronized',              # is DC fully synced
    'isGlobalCatalogReady',        # is GC ready
]

DC_FUNC_LEVELS = {
    '0': 'Windows 2000',
    '2': 'Windows Server 2003',
    '3': 'Windows Server 2008',
    '4': 'Windows Server 2008 R2',
    '5': 'Windows Server 2012',
    '6': 'Windows Server 2012 R2',
    '7': 'Windows Server 2016/2019/2022',
    '10': 'Windows Server 2025',
}

# Also update the ROOTDSE_ATTRS comment

def build_rootdse_request(message_id=1):
    """
    Build a BER-encoded anonymous LDAP SearchRequest for rootDSE.

    Equivalent to: ldapsearch -x -H ldap://DC -b "" -s base "(objectClass=*)" <attrs>

    Uses TCP (SOCK_STREAM) — this IS a standard LDAP bind, not a cLDAP request.
    Event 5156 WILL fire for this. netlogon.log will NOT (not a Ping).
    """
    # Filter: (objectClass=*) — present filter, tag 0x87
    filter_bytes = bytes([0x87]) + bytes([len(b'objectClass')]) + b'objectClass'

    # Requested attributes — explicit list plus * for anything we missed
    attr_list = b''
    for attr in ROOTDSE_ATTRS + ['*']:
        attr_list += ber_octet_string(attr)
    attributes = ber_sequence(attr_list)

    # SearchRequest body
    base_dn    = ber_octet_string('')          # rootDSE = empty base DN
    scope      = ber_enum(0)                   # baseObject
    deref      = ber_enum(0)                   # neverDerefAliases
    size_limit = ber_integer(0)
    time_limit = ber_integer(0)
    types_only = bytes([0x01, 0x01, 0x00])     # FALSE

    search_body = (base_dn + scope + deref + size_limit +
                   time_limit + types_only + filter_bytes + attributes)

    search_request = bytes([0x63]) + ber_length(len(search_body)) + search_body
    msg_id_encoded = ber_integer(message_id)
    return ber_sequence(msg_id_encoded + search_request)


def parse_ber_string(data, offset):
    """
    Parse a BER value at offset, return (value_str, next_offset).
    Handles OctetString, GeneralString, UTF8String, INTEGER, BOOLEAN, ENUMERATED.
    """
    if offset >= len(data):
        return None, offset

    tag = data[offset]

    # Tags we handle
    STRING_TAGS  = (0x04, 0x1B, 0x0C, 0x1C, 0x1E)  # Octet, General, UTF8, Universal, BMP
    INTEGER_TAGS = (0x02, 0x0A)                       # INTEGER, ENUMERATED
    BOOL_TAGS    = (0x01,)

    if tag not in STRING_TAGS + INTEGER_TAGS + BOOL_TAGS:
        return None, offset

    offset += 1

    # Parse length
    if offset >= len(data):
        return None, offset
    if data[offset] & 0x80:
        num_bytes = data[offset] & 0x7F
        if offset + 1 + num_bytes > len(data):
            return None, offset
        length = int.from_bytes(data[offset+1:offset+1+num_bytes], 'big')
        offset += 1 + num_bytes
    else:
        length = data[offset]
        offset += 1

    value_bytes = data[offset:offset+length]

    if tag in INTEGER_TAGS:
        # Decode as integer, return as string
        int_val = int.from_bytes(value_bytes, 'big', signed=False)
        return str(int_val), offset + length
    elif tag in BOOL_TAGS:
        return 'TRUE' if value_bytes and value_bytes[0] != 0 else 'FALSE', offset + length
    else:
        try:
            return value_bytes.decode('utf-8', errors='replace'), offset + length
        except Exception:
            return repr(value_bytes), offset + length


def parse_rootdse_response(data):
    """
    Extract attribute name/value pairs from LDAP SearchResultEntry response.
    Returns dict of {attr_name: [values]}.
    """
    results = {}
    i = 0
    while i < len(data):
        # Look for SearchResultEntry: Application 4 = 0x64
        if data[i] == 0x64:
            i += 1
            # Skip length
            if data[i] & 0x80:
                nb = data[i] & 0x7F
                i += 1 + nb
            else:
                i += 1
            # DN (OctetString)
            _, i = parse_ber_string(data, i)
            # AttributeList: SEQUENCE of SEQUENCE{attr, SET{values}}
            if i < len(data) and data[i] == 0x30:
                i += 1
                if data[i] & 0x80:
                    nb = data[i] & 0x7F
                    attr_list_len = int.from_bytes(data[i+1:i+1+nb], 'big')
                    i += 1 + nb
                else:
                    attr_list_len = data[i]
                    i += 1
                end = i + attr_list_len
                while i < end:
                    if i >= len(data) or data[i] != 0x30:
                        break
                    i += 1
                    if data[i] & 0x80:
                        nb = data[i] & 0x7F
                        seq_len = int.from_bytes(data[i+1:i+1+nb], 'big')
                        i += 1 + nb
                    else:
                        seq_len = data[i]
                        i += 1
                    seq_end = i + seq_len
                    attr_name, i = parse_ber_string(data, i)
                    if attr_name is None:
                        i = seq_end
                        continue
                    values = []
                    if i < seq_end and data[i] == 0x31:  # SET
                        i += 1
                        if data[i] & 0x80:
                            nb = data[i] & 0x7F
                            set_len = int.from_bytes(data[i+1:i+1+nb], 'big')
                            i += 1 + nb
                        else:
                            set_len = data[i]
                            i += 1
                        set_end = i + set_len
                        while i < set_end:
                            val, i = parse_ber_string(data, i)
                            if val is not None:
                                values.append(val)
                            else:
                                break
                    if attr_name:
                        results[attr_name] = values
                    i = seq_end
            break
        i += 1
    return results


def query_rootdse(target, port=389, timeout=5.0):
    """
    Query rootDSE anonymously over TCP.
    Returns (dict of attributes, error_string).
    """
    request = build_rootdse_request(message_id=1)

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((target, port))

        # Send anonymous bind request first (messageID=1, simple bind, empty DN, empty password)
        bind_body = (ber_integer(3) +          # version = LDAPv3
                     ber_octet_string('') +     # DN = ""  (anonymous)
                     bytes([0x80, 0x00]))        # simple auth, empty password (context 0, primitive)
        bind_req = bytes([0x60]) + ber_length(len(bind_body)) + bind_body
        bind_msg = ber_sequence(ber_integer(1) + bind_req)
        sock.sendall(bind_msg)

        # Read bind response (we don't check it — anonymous always succeeds or we timeout)
        bind_resp = sock.recv(1024)

        # Send rootDSE search
        search_msg = build_rootdse_request(message_id=2)
        sock.sendall(search_msg)

        # Read response — may come in multiple chunks
        response = b''
        sock.settimeout(3.0)
        try:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
                # Stop when we have SearchResultDone (0x65 in application tags)
                if b'\x65' in response[len(response)//2:]:
                    break
        except socket.timeout:
            pass

        sock.close()
        attrs = parse_rootdse_response(response)
        return attrs, None

    except ConnectionRefusedError:
        return {}, f"Connection refused — is LDAP running on {target}:{port}?"
    except socket.timeout:
        return {}, f"Timeout connecting to {target}:{port}"
    except Exception as e:
        return {}, str(e)


def format_dc_time(time_str):
    """Convert LDAP generalizedTime to readable format."""
    try:
        # Format: YYYYMMDDHHmmss.0Z
        dt = datetime.datetime.strptime(time_str[:14], '%Y%m%d%H%M%S')
        return dt.strftime('%Y-%m-%d %H:%M:%S UTC')
    except Exception:
        return time_str


def print_recon_results(attrs, target):
    """Pretty-print rootDSE recon results."""
    print()
    print(f"  ┌─ rootDSE Recon — {target} {'─' * (44 - len(target))}")

    def show(label, key, transform=None):
        vals = attrs.get(key, [])
        if vals:
            val = vals[0] if len(vals) == 1 else vals
            if transform:
                val = transform(val) if isinstance(val, str) else [transform(v) for v in val]
            if isinstance(val, list):
                print(f"  │  {label:<28} {val[0]}")
                for v in val[1:]:
                    print(f"  │  {'':28} {v}")
            else:
                print(f"  │  {label:<28} {val}")

    show('DC Hostname',          'dnsHostName')
    show('Domain',               'defaultNamingContext')
    show('Forest Root',          'rootDomainNamingContext')
    show('Configuration NC',     'configurationNamingContext')
    show('DC Service Name',      'dsServiceName')
    show('Kerberos SPN',         'ldapServiceName')

    # Server name contains site info: CN=DCNAME,CN=Servers,CN=SITE,...
    server_name = attrs.get('serverName', [''])[0]
    if server_name:
        parts = server_name.split(',')
        dc_cn   = next((p.split('=')[1] for p in parts if p.strip().startswith('CN=') and 'Servers' not in p and 'Sites' not in p and 'Configuration' not in p), '')
        site_cn = next((p.split('=')[1] for p in parts if 'Sites' in server_name and parts.index(p) > 0 and p.strip().startswith('CN=') and p.strip() != 'CN=Servers'), '')
        if dc_cn:
            print(f"  │  {'DC NetBIOS Name':<28} {dc_cn}")
        if site_cn:
            print(f"  │  {'AD Site':<28} {site_cn}")

    # Naming contexts — all of them
    ncs = attrs.get('namingContexts', [])
    if ncs:
        print(f"  │  {'Naming Contexts':<28} {ncs[0]}")
        for nc in ncs[1:]:
            print(f"  │  {'':28} {nc}")

    # Functional levels
    df  = attrs.get('domainFunctionality',           [''])[0]
    ff  = attrs.get('forestFunctionality',           [''])[0]
    dcf = attrs.get('domainControllerFunctionality', [''])[0]
    if df:
        print(f"  │  {'Domain Functional Level':<28} {DC_FUNC_LEVELS.get(df, df)} ({df})")
    if ff:
        print(f"  │  {'Forest Functional Level':<28} {DC_FUNC_LEVELS.get(ff, ff)} ({ff})")
    if dcf:
        print(f"  │  {'DC Functional Level':<28} {DC_FUNC_LEVELS.get(dcf, dcf)} ({dcf})")

    # DC clock
    ct = attrs.get('currentTime', [''])[0]
    if ct:
        print(f"  │  {'DC Current Time':<28} {format_dc_time(ct)}")

    # LDAP / SASL
    ldap_ver  = attrs.get('supportedLDAPVersion', [])
    sasl_mechs = attrs.get('supportedSASLMechanisms', [])
    if ldap_ver:
        print(f"  │  {'LDAP Versions':<28} {', '.join(ldap_ver)}")
    if sasl_mechs:
        print(f"  │  {'SASL Mechanisms':<28} {', '.join(sasl_mechs)}")

    # GC / sync status
    is_gc   = attrs.get('isGlobalCatalogReady', [''])[0]
    is_sync = attrs.get('isSynchronized',       [''])[0]
    usn     = attrs.get('highestCommittedUSN',   [''])[0]
    if is_gc:
        print(f"  │  {'Global Catalog Ready':<28} {is_gc}")
    if is_sync:
        print(f"  │  {'AD Synchronized':<28} {is_sync}")
    if usn:
        print(f"  │  {'Highest Committed USN':<28} {usn}")

    print(f"  └{'─' * 55}")
    print()

    # Detection note
    print(f"  [!] Detection note: rootDSE query uses TCP — Event 5156 fires.")
    print(f"      netlogon.log does NOT fire (this is regular LDAP, not an LDAP Ping).")
    print()


def main():
    parser = argparse.ArgumentParser(
        description='cldap_ping.py — True UDP cLDAP LDAP Ping enumerator + anonymous rootDSE recon',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Detection fingerprint per mode:
  --recon only       Event 5156 fires (TCP), netlogon.log silent
  Username enum      Event 5156 silent (UDP), netlogon.log fires
  Both combined      Event 5156 fires for recon, netlogon.log fires for enum

Examples:
  python3 cldap_ping.py -t 10.0.1.10 --recon
  python3 cldap_ping.py -t 10.0.1.10 -u tony.soprano
  python3 cldap_ping.py -t 10.0.1.10 --recon -f usernames.txt
  python3 cldap_ping.py -t 10.0.1.10 -f usernames.txt --delay 0.1 --output valid.txt --quiet
        """
    )
    parser.add_argument('-t', '--target',   required=True,  help='DC IP or hostname')
    parser.add_argument('-u', '--username',                  help='Single username to test')
    parser.add_argument('-f', '--file',                      help='File with one username per line')
    parser.add_argument('-p', '--port',     type=int, default=389, help='UDP port for LDAP Ping (default: 389)')
    parser.add_argument('--recon',          action='store_true',   help='Query rootDSE anonymously via TCP first')
    parser.add_argument('--recon-port',     type=int, default=389, help='TCP port for rootDSE query (default: 389)')
    parser.add_argument('--timeout',        type=float, default=2.0, help='Per-request timeout seconds')
    parser.add_argument('--delay',          type=float, default=0.0, help='Delay between requests seconds')
    parser.add_argument('--output', '-o',                   help='Write valid accounts to file')
    parser.add_argument('--quiet', '-q',    action='store_true', help='Only show valid accounts and recon')
    parser.add_argument('--verbose', '-v',  action='store_true', help='Show full response details')

    args = parser.parse_args()

    if not args.recon and not args.username and not args.file:
        parser.error("Specify --recon, --username, --file, or a combination")

    # ── Phase 1: rootDSE recon (TCP) ─────────────────────────────────────────
    domain_hint = ''
    if args.recon:
        if not args.quiet:
            print(f"[*] Phase 1: Anonymous rootDSE recon — {args.target}:{args.recon_port} (TCP)")
            print(f"    Detection: Event 5156 WILL fire | netlogon.log will NOT")

        attrs, err = query_rootdse(args.target, port=args.recon_port, timeout=args.timeout + 3)

        if err:
            print(f"[!] rootDSE query failed: {err}")
        elif not attrs:
            print(f"[!] rootDSE returned no attributes — anonymous access may be restricted")
        else:
            print_recon_results(attrs, args.target)
            # Extract domain hint for display
            dnc = attrs.get('defaultNamingContext', [''])[0]
            if dnc:
                domain_hint = dnc.replace('DC=', '').replace(',', '.').lower()

    # ── Phase 2: UDP LDAP Ping username enumeration ───────────────────────────
    usernames = []
    if args.username:
        usernames.append(args.username.strip())
    if args.file:
        try:
            with open(args.file) as f:
                usernames.extend(line.strip() for line in f if line.strip())
        except FileNotFoundError:
            print(f"[!] File not found: {args.file}", file=sys.stderr)
            sys.exit(1)

    if not usernames:
        return 0

    if not args.quiet:
        print(f"[*] Phase 2: UDP cLDAP Ping enumeration — {args.target}:{args.port}")
        print(f"    Transport: UDP (SOCK_DGRAM) — no TCP connection established")
        print(f"    Detection: Event 5156 WILL NOT fire | netlogon.log WILL capture")
        if domain_hint:
            print(f"    Domain:    {domain_hint}")
        print(f"    Usernames: {len(usernames)}")
        print()

    valid_accounts = []
    hits = 0
    misses = 0
    timeouts = 0

    for i, username in enumerate(usernames, 1):
        is_valid, opcode, elapsed_ms = ldap_ping_udp(
            args.target, username,
            port=args.port,
            timeout=args.timeout,
            message_id=i % 65535
        )

        if opcode is None:
            timeouts += 1
            if not args.quiet:
                print(f"  TIMEOUT  {username}")
        elif is_valid:
            hits += 1
            valid_accounts.append(username)
            print(f"  VALID    {username:<30} [{opcode_name(opcode)}] {elapsed_ms:.1f}ms")
        else:
            misses += 1
            if not args.quiet:
                print(f"  miss     {username:<30} [{opcode_name(opcode)}] {elapsed_ms:.1f}ms")

        if args.delay > 0 and i < len(usernames):
            time.sleep(args.delay)

    print()
    print(f"[*] Done — {hits} valid / {misses} unknown / {timeouts} timeout "
          f"({len(usernames)} total)")

    if args.output and valid_accounts:
        with open(args.output, 'w') as f:
            f.write('\n'.join(valid_accounts) + '\n')
        print(f"[*] Valid accounts written to: {args.output}")

    return 0


if __name__ == '__main__':
    sys.exit(main())
