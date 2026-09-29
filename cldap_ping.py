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

  Lab-confirmed (Part 6): across 25 inbound cLDAP UDP datagrams to the Netlogon
  socket, Event 5156 fired ZERO times while netlogon.log logged every one, on
  the SAME DC where the TCP runs DID produce 5156 (protocol 6, full source IP),
  so Filtering Platform Connection auditing was on and working. WFP does log UDP
  flows in general (e.g. outbound DNS, protocol 17), but an unsolicited inbound
  datagram to an unconnected listening socket does not traverse ALE
  accept-authorization the way a TCP SYN does, so no per-datagram 5156 is
  emitted. Event 1644 never fires either: the LDAP Ping is answered by Netlogon
  and never reaches the LDAP search engine.

Usage:
  python3 cldap_ping.py -t 10.0.1.10 --recon
  python3 cldap_ping.py -t 10.0.1.10 -u tony.soprano
  python3 cldap_ping.py -t 10.0.1.10 -f usernames.txt
  python3 cldap_ping.py -t 10.0.1.10 --recon -f usernames.txt --output valid.txt

Author: Andrew Schwartz (@4ndr3w6S)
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
    """Encode a non-negative integer as a BER INTEGER (tag 0x02).

    Uses minimal two's-complement encoding and prepends a 0x00 pad when the
    top bit of the leading byte is set, so values >= 0x80 are not misread as
    negative. (The previous 2-byte path encoded 0x8000-0xFFFF as a negative
    integer, which malformed the messageID for wordlists >= 32768 names.)
    """
    if value < 0:
        raise ValueError("ber_integer only encodes non-negative values")
    if value == 0:
        return bytes([0x02, 0x01, 0x00])
    v = value.to_bytes((value.bit_length() + 7) // 8, 'big')
    if v[0] & 0x80:
        v = b'\x00' + v
    return bytes([0x02]) + ber_length(len(v)) + v


def build_ldap_ping(username, message_id=1):
    """
    Build a BER-encoded LDAP SearchRequest for an LDAP Ping.

    The filter is: (&(NtVer=\x06\x00\x00\x00)(AAC=\x10\x00\x00\x00)(User=<username>))

    NtVer = 0x00000006 = NETLOGON_NT_VERSION_5 (0x2) | NETLOGON_NT_VERSION_5EX (0x4)
            Requesting _5EX makes the DC answer with the extended response
            (LOGON_SAM_LOGON_RESPONSE_EX, opcode 23) for a valid account.
    AAC   = 0x00000010 = USER_NORMAL_ACCOUNT in the SAMR account-control (ACB)
            scheme, MS-SAMR 2.2.1.12 — NOT the LDAP userAccountControl attribute,
            where a normal account is 0x200 and 0x10 is LOCKOUT. This is the
            AllowableAccountControlBits filter (MS-ADTS 6.3.3): it restricts
            matches to normal account TYPES, so machine/trust/DC accounts do not
            match. A disabled-but-normal account still has ACB_NORMAL set and
            passes this bitmask; it is excluded a step later by the account-
            enabled check (NlSamVerifyUserAccountEnabled), not by the AAC filter.
            Both a disabled normal account and a nonexistent principal surface as
            USER_UNKNOWN_EX (opcode 25), so a "miss" means "not an enabled normal
            user account", not strictly "does not exist". (NOT DS_AVOID_SELF.)

    Both are little-endian 4-byte values stored as LDAP OctetStrings.

    MS-ADTS section 6.3.3: LDAP Ping filter specification
    """

    # NtVer and AAC values (little-endian 4-byte)
    ntver_val = b'\x06\x00\x00\x00'   # NETLOGON_NT_VERSION_5 | NETLOGON_NT_VERSION_5EX
    aac_val   = b'\x10\x00\x00\x00'   # USER_NORMAL_ACCOUNT (SAMR ACB, MS-SAMR 2.2.1.12)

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


def ldap_ping_udp(target, username, port=389, timeout=2.0, message_id=1, retries=2):
    """
    Send a cLDAP ping over UDP and return (is_valid, opcode, response_time_ms).

    Opens a fresh UDP socket per call (one flow per query). Retries on timeout
    up to `retries` attempts, since a single dropped datagram would otherwise be
    a false "unknown". Ignores datagrams whose source is not the target, so a
    stray/spoofed packet on the port cannot be mistaken for the DC's reply.

    Returns:
        is_valid (bool):     True if account exists and is enabled
        opcode (int|None):   Raw response opcode byte, or None on timeout
        elapsed_ms (float):  Round-trip time in milliseconds
    """
    packet = build_ldap_ping(username, message_id)
    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        target_ip = target

    for _ in range(max(1, retries)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            t0 = time.monotonic()
            sock.sendto(packet, (target, port))
            deadline = t0 + timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise socket.timeout()
                sock.settimeout(remaining)
                data, addr = sock.recvfrom(4096)
                if addr[0] != target_ip:
                    continue                     # not from the DC — keep waiting
                elapsed = (time.monotonic() - t0) * 1000
                opcode, _ = parse_response(data)
                is_valid = opcode in VALID_OPCODES
                return is_valid, opcode, elapsed
        except socket.timeout:
            continue                             # retry
        finally:
            sock.close()

    return False, None, timeout * 1000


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
    Extract attribute name/value pairs from an LDAP SearchResultEntry.
    Returns dict of {attr_name: [values]}.

    Bounds-checked and exception-safe: a truncated or malformed buffer yields
    whatever parsed cleanly rather than raising (which previously discarded all
    recon via the broad except in query_rootdse).
    """
    results = {}
    if not data:
        return results
    n = len(data)
    try:
        i = 0
        while i < n and data[i] != 0x64:    # find SearchResultEntry [APPLICATION 4]
            i += 1
        if i >= n:
            return results
        i += 1
        _, i = _ber_len_at(data, i)         # skip entry length
        if i is None:
            return results
        _, i = parse_ber_string(data, i)    # skip DN
        if i is None or i >= n or data[i] != 0x30:   # AttributeList SEQUENCE
            return results
        i += 1
        attr_list_len, i = _ber_len_at(data, i)
        if attr_list_len is None:
            return results
        end = min(i + attr_list_len, n)
        while i < end:
            if data[i] != 0x30:             # each Attribute is a SEQUENCE
                break
            i += 1
            seq_len, i = _ber_len_at(data, i)
            if seq_len is None:
                break
            seq_end = min(i + seq_len, n)
            attr_name, i = parse_ber_string(data, i)
            if attr_name is None:
                i = seq_end
                continue
            values = []
            if i < seq_end and data[i] == 0x31:      # values SET
                i += 1
                set_len, i = _ber_len_at(data, i)
                if set_len is None:
                    break
                set_end = min(i + set_len, n)
                while i < set_end:
                    val, i = parse_ber_string(data, i)
                    if val is None:
                        break
                    values.append(val)
            results[attr_name] = values
            i = seq_end
    except (IndexError, ValueError, TypeError):
        pass
    return results


def _ber_len_at(data, offset):
    """Read a BER length at offset. Return (length, header_end) or (None, None)
    if the buffer does not yet hold the full length field."""
    if offset >= len(data):
        return None, None
    b = data[offset]
    if b & 0x80:
        nb = b & 0x7F
        if nb == 0:                      # indefinite form not used by LDAP
            return None, None
        if offset + 1 + nb > len(data):
            return None, None            # length bytes not fully arrived
        return int.from_bytes(data[offset + 1:offset + 1 + nb], 'big'), offset + 1 + nb
    return b, offset + 1


def recv_ldap_message(sock, buf):
    """Read one complete LDAPMessage (a 0x30 SEQUENCE) from sock, using any
    bytes already in buf. Returns (message_bytes, remaining_buf), or
    (None, buf) on close / timeout / non-LDAP data. Length-framed, so it never
    guesses at boundaries by scanning for a byte value."""
    while True:
        if buf and buf[0] != 0x30:
            return None, buf             # not an LDAPMessage SEQUENCE
        length, hdr_end = _ber_len_at(buf, 1) if buf else (None, None)
        if length is not None:
            total = hdr_end + length
            if len(buf) >= total:
                return buf[:total], buf[total:]
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            return None, buf
        if not chunk:
            return None, buf
        buf += chunk


def ldap_protocol_op_tag(msg):
    """Return the protocolOp application tag of an LDAPMessage (e.g. 0x64
    SearchResultEntry, 0x65 SearchResultDone), or None if unparseable."""
    length, i = _ber_len_at(msg, 1)      # step over outer SEQUENCE header
    if length is None or i is None or i >= len(msg):
        return None
    if msg[i] != 0x02:                    # messageID INTEGER
        return None
    mlen, j = _ber_len_at(msg, i + 1)
    if mlen is None:
        return None
    k = j + mlen
    return msg[k] if k < len(msg) else None


def query_rootdse(target, port=389, timeout=5.0):
    """
    Query rootDSE anonymously over TCP.
    Returns (dict of attributes, error_string).
    """
    sock = None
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

        # Read the bind response as a full framed message (we don't inspect it —
        # anonymous simple bind either succeeds or the search below fails).
        buf = b''
        _, buf = recv_ldap_message(sock, buf)

        # Send rootDSE search (messageID=2)
        sock.sendall(build_rootdse_request(message_id=2))

        # Read framed messages until SearchResultDone (0x65) or the peer closes.
        # We keep the SearchResultEntry (0x64) for parsing.
        sock.settimeout(3.0)
        entry = None
        while True:
            msg, buf = recv_ldap_message(sock, buf)
            if msg is None:
                break
            tag = ldap_protocol_op_tag(msg)
            if tag == 0x64:               # SearchResultEntry
                entry = msg
            elif tag == 0x65:             # SearchResultDone
                break

        attrs = parse_rootdse_response(entry) if entry else {}
        return attrs, None

    except ConnectionRefusedError:
        return {}, f"Connection refused — is LDAP running on {target}:{port}?"
    except socket.timeout:
        return {}, f"Timeout connecting to {target}:{port}"
    except Exception as e:
        return {}, str(e)
    finally:
        if sock is not None:
            sock.close()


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

    # serverName is CN=<dc>,CN=Servers,CN=<site>,CN=Sites,CN=Configuration,DC=...
    # Anchor on the "CN=Servers" RDN: the DC name is the RDN before it and the
    # site is the RDN after it. Robust to values that happen to contain 'e'/'Site'.
    server_name = attrs.get('serverName', [''])[0]
    if server_name:
        rdns = [p.strip() for p in server_name.split(',')]
        dc_cn = site_cn = ''
        for idx, rdn in enumerate(rdns):
            if rdn == 'CN=Servers':
                if idx - 1 >= 0 and rdns[idx - 1].startswith('CN='):
                    dc_cn = rdns[idx - 1][3:]
                if idx + 1 < len(rdns) and rdns[idx + 1].startswith('CN='):
                    site_cn = rdns[idx + 1][3:]
                break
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
  Username enum      netlogon.log fires (UDP); Event 5156 does NOT fire for the
                     inbound cLDAP datagram (lab-confirmed, Part 6), and Event
                     1644 never fires (the ping never reaches the LDAP engine)
  Both combined      recon leaves a TCP 5156; enum leaves only the netlogon.log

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
    parser.add_argument('--retries',        type=int,   default=2,   help='UDP send attempts before declaring a timeout (default: 2)')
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
        print(f"    Detection: netlogon.log WILL capture | Event 5156 does NOT "
              f"fire for the UDP cLDAP datagram (lab-confirmed)")
        if domain_hint:
            print(f"    Domain:    {domain_hint}")
        print(f"    Usernames: {len(usernames)}")
        print()

    valid_accounts = []
    hits = 0
    misses = 0
    timeouts = 0
    paused = 0

    PAUSE_OPCODES = {LOGON_SAM_PAUSE_RESPONSE, LOGON_SAM_PAUSE_RESPONSE_EX}

    for i, username in enumerate(usernames, 1):
        is_valid, opcode, elapsed_ms = ldap_ping_udp(
            args.target, username,
            port=args.port,
            timeout=args.timeout,
            message_id=i % 65535,
            retries=args.retries
        )

        if opcode is None:
            timeouts += 1
            if not args.quiet:
                print(f"  TIMEOUT  {username}")
        elif opcode in PAUSE_OPCODES:
            # DC is throttling — this is NOT a verdict on the account. Treating
            # it as a miss would silently corrupt results during fast runs.
            paused += 1
            print(f"  PAUSE    {username:<30} [DC throttling — result unreliable] {elapsed_ms:.1f}ms")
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
    print(f"[*] Done — {hits} valid / {misses} unknown / {timeouts} timeout"
          f"{f' / {paused} PAUSED' if paused else ''} ({len(usernames)} total)")
    if paused:
        print(f"[!] {paused} response(s) were DC PAUSE (rate-limiting), not account "
              f"verdicts. Re-run those with a larger --delay; results are incomplete.")

    if args.output and valid_accounts:
        with open(args.output, 'w') as f:
            f.write('\n'.join(valid_accounts) + '\n')
        print(f"[*] Valid accounts written to: {args.output}")

    return 0


if __name__ == '__main__':
    sys.exit(main())
