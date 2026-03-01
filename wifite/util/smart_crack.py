#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
smart_crack.py — Intelligent pre-crack pass before main wordlist attack.

Pipeline order (fastest to slowest):
  1. ESSID micro-wordlist   — target-specific guesses (milliseconds)
  2. Vendor default PINs    — router-default passwords via OUI lookup (seconds)
  3. Wordlist validation    — reject bad wordlists before wasting time
  4. Background cracking    — crack previous handshake while capturing next one

All functions are self-contained and gracefully no-op when tools are missing.
"""

import os
import re
import time
import threading
import itertools

from ..config import Configuration
from ..util.color import Color
from ..util.logger import log_info, log_debug, log_warning


# ─── Vendor default password patterns ────────────────────────────────────────
# Key = OUI prefix (uppercase no-colon), value = list of candidate passwords
# These are PUBLICLY DOCUMENTED default passwords from vendor manuals / CVE data.
# Add more as you encounter them.
VENDOR_OUI_PASSWORDS = {
    # TP-Link (many models): 8-digit numeric default on label
    '00:1D:0F': ['12345678', 'admin123', 'tplink123'],
    'E8:DE:27': ['12345678', 'admin123'],
    'C0:4A:00': ['12345678'],
    # Netgear: "password" or "Password1"
    '00:14:6C': ['password', 'Password1', 'netgear'],
    '20:E5:2A': ['password', 'Password1'],
    'A0:21:B7': ['password', 'Password1'],
    # D-Link
    '00:1C:F0': ['', 'admin', 'D-Link'],
    '14:D6:4D': ['admin', ''],
    # Asus
    'AC:22:0B': ['admin', 'asus', '1234567890'],
    '10:C3:7B': ['admin', 'admin1234'],
    # Huawei (common ISP-deployed)
    '00:E0:FC': ['HuaweiUser', 'admin', '12345678'],
    '00:46:4B': ['admin@huawei', '12345678'],
    # ZTE
    '00:26:ED': ['admin', 'zte', '12345678'],
    # Belkin
    '00:17:3F': ['', 'admin'],
    # Linksys / Cisco
    '00:14:BF': ['admin', ''],
    '00:1A:70': ['admin', ''],
    # Generic fallbacks (tried last when OUI doesn't match above)
    '__generic__': [
        'admin', 'password', '12345678', '123456789', '1234567890',
        'password1', 'Password1', 'admin123', 'letmein', 'welcome',
        'qwerty123', 'pass1234', '11111111', '00000000',
    ],
}

# ─── ESSID keyword → common password suffixes ─────────────────────────────
# When ESSID contains these words, try these extras first.
ESSID_KEYWORD_EXTRAS = {
    'home':    ['home1234', 'myhome', 'home@123'],
    'wifi':    ['wifi1234', 'mywifi', 'WiFi1234'],
    'net':     ['network1', 'net1234'],
    'link':    ['link1234', 'mylink'],
    'tp':      ['tp-link', 'tplink'],
    'netgear': ['netgear1', 'NETGEAR'],
    'asus':    ['asus@123', 'asusrouter'],
    'dlink':   ['dlink123', 'D-Link'],
    'fiber':   ['fiber123', 'myfiber'],
    'router':  ['router123', 'myrouter'],
    'office':  ['office123', 'Office1'],
    'guest':   ['guest123', 'Guest123'],
    'free':    ['freeWifi', 'freewifi'],
}


class SmartCrack:
    """High-level smart cracking utilities called before the main wordlist attack."""

    # ──────────────────────────────────────────────────────────────────────────
    # 1. ESSID-based micro-wordlist generation
    # ──────────────────────────────────────────────────────────────────────────

    @staticmethod
    def generate_essid_wordlist(essid, bssid):
        """
        Generate a tiny target-specific wordlist from ESSID + BSSID patterns.

        Returns the absolute path to a temp wordlist file, or None if essid is empty.

        Candidates include:
          - essid + year (2015-2026)
          - essid + common suffixes (!@#123 etc.)
          - case variants
          - last 6/8 digits of BSSID (many routers use this as default PIN)
          - keyword-based extras (home, wifi, net, etc.)
        """
        if not essid:
            log_debug('SmartCrack', 'No ESSID provided, skipping ESSID wordlist')
            return None

        candidates = set()

        # Raw ESSID
        candidates.add(essid)

        # ESSID + common suffixes
        common_suffixes = [
            '1', '12', '123', '1234', '12345', '123456', '1234567', '12345678',
            '!', '@', '#', '!@#', '123!', '1234!',
            '2020', '2021', '2022', '2023', '2024', '2025', '2026',
            '_admin', '_pass', '_wifi', '@home', '_1', '_123',
        ]
        for suffix in common_suffixes:
            candidates.add(essid + suffix)
            candidates.add(essid.lower() + suffix)
            candidates.add(essid.upper() + suffix)
            candidates.add(essid.capitalize() + suffix)

        # Year patterns: EssidYYYY, Essid_YYYY, Essid@YYYY
        for year in range(2015, 2027):
            candidates.add(f'{essid}{year}')
            candidates.add(f'{essid}{year}!')
            candidates.add(f'{essid}_{year}')
            candidates.add(f'{essid}@{year}')
            candidates.add(f'{essid.lower()}{year}')
            candidates.add(f'{essid.capitalize()}{year}')

        # Keyword extras
        essid_lower = essid.lower()
        for keyword, extras in ESSID_KEYWORD_EXTRAS.items():
            if keyword in essid_lower:
                candidates.update(extras)

        # BSSID-based candidates (many routers use last digits as default password)
        if bssid:
            bssid_clean = bssid.replace(':', '').replace('-', '')
            candidates.add(bssid_clean[-8:])   # Last 8 hex digits
            candidates.add(bssid_clean[-6:])   # Last 6 hex digits
            candidates.add(bssid_clean[-8:].upper())
            candidates.add(bssid_clean[-6:].upper())
            # Decimal interpretation of last 8 digits
            try:
                dec_val = str(int(bssid_clean[-8:], 16))
                if 8 <= len(dec_val) <= 12:
                    candidates.add(dec_val)
            except ValueError:
                pass

        # Filter to valid WPA lengths (8-63 chars) and no whitespace-only
        valid = [c for c in candidates if c and 8 <= len(c) <= 63 and c.strip() == c]

        if not valid:
            return None

        # Write to temp file
        wordlist_path = Configuration.temp(f'essid_{re.sub(chr(92) + "W", "", essid)[:20]}_smart.txt')
        try:
            with open(wordlist_path, 'w', encoding='utf-8', errors='ignore') as f:
                f.write('\n'.join(valid) + '\n')
            log_info('SmartCrack', f'Generated ESSID wordlist: {len(valid)} candidates → {wordlist_path}')
            Color.pl('{+} {C}Smart crack: generated {G}%d{C} ESSID-based candidates{W}' % len(valid))
            return wordlist_path
        except (IOError, OSError) as e:
            log_warning('SmartCrack', f'Failed to write ESSID wordlist: {e}')
            return None

    # ──────────────────────────────────────────────────────────────────────────
    # 2. Vendor default password lookup via OUI
    # ──────────────────────────────────────────────────────────────────────────

    @staticmethod
    def get_vendor_defaults(bssid):
        """
        Look up vendor default passwords based on BSSID OUI prefix.

        Returns list of password strings (may be empty).
        Always returns __generic__ passwords as a last-resort fallback.
        """
        if not bssid:
            return VENDOR_OUI_PASSWORDS.get('__generic__', [])

        # Normalize BSSID to uppercase with colons
        bssid_upper = bssid.upper()

        # Try progressively shorter OUI prefixes (xx:xx:xx → xx:xx → xx)
        parts = bssid_upper.split(':')
        passwords = []
        for length in (3, 2, 1):
            prefix = ':'.join(parts[:length])
            if prefix in VENDOR_OUI_PASSWORDS:
                passwords = list(VENDOR_OUI_PASSWORDS[prefix])
                log_debug('SmartCrack', f'Matched OUI prefix {prefix} → {len(passwords)} vendor defaults')
                break

        # Always include generic defaults
        generic = VENDOR_OUI_PASSWORDS.get('__generic__', [])
        all_passwords = list(dict.fromkeys(passwords + generic))  # Deduplicate, preserve order

        return all_passwords

    @staticmethod
    def generate_vendor_wordlist(bssid):
        """
        Write vendor default passwords to a temp wordlist file.

        Returns the path to the file, or None if no candidates.
        """
        passwords = SmartCrack.get_vendor_defaults(bssid)
        valid = [p for p in passwords if p and 8 <= len(p) <= 63]
        if not valid:
            return None

        wordlist_path = Configuration.temp('vendor_defaults.txt')
        try:
            with open(wordlist_path, 'w', encoding='utf-8') as f:
                f.write('\n'.join(valid) + '\n')
            log_info('SmartCrack', f'Vendor wordlist: {len(valid)} passwords → {wordlist_path}')
            Color.pl('{+} {C}Smart crack: {G}%d{C} vendor-default candidates{W}' % len(valid))
            return wordlist_path
        except (IOError, OSError) as e:
            log_warning('SmartCrack', f'Failed to write vendor wordlist: {e}')
            return None

    # ──────────────────────────────────────────────────────────────────────────
    # 3. Wordlist quality validation
    # ──────────────────────────────────────────────────────────────────────────

    @staticmethod
    def validate_wordlist(path):
        """
        Check if a wordlist is worth using before wasting attack time on it.

        Returns (bool, str) — (is_valid, reason_if_invalid)
        """
        if not path:
            return False, 'No wordlist path specified'

        if not os.path.exists(path):
            return False, f'File not found: {path}'

        size = os.path.getsize(path)
        if size == 0:
            return False, 'Wordlist is empty (0 bytes)'

        if size < 500:
            return False, f'Wordlist is suspiciously small ({size} bytes) — likely useless'

        # Sample first 20 lines and check WPA length validity
        valid_lines = 0
        try:
            with open(path, 'rb') as f:
                for i, raw_line in enumerate(f):
                    if i >= 20:
                        break
                    line = raw_line.decode('utf-8', errors='ignore').strip()
                    if 8 <= len(line) <= 63:
                        valid_lines += 1
        except (IOError, OSError) as e:
            return False, f'Cannot read wordlist: {e}'

        if valid_lines == 0:
            return False, 'First 20 lines have no entries with valid WPA length (8-63 chars)'

        log_info('SmartCrack', f'Wordlist validated: {path} ({size:,} bytes)')
        return True, 'OK'

    # ──────────────────────────────────────────────────────────────────────────
    # 4. Full quick-crack pass (runs before main wordlist)
    # ──────────────────────────────────────────────────────────────────────────

    @staticmethod
    def quick_crack(hash_file, hashcat_mode, essid, bssid, show_command=False):
        """
        Run a fast pre-crack pass on the hash file using:
          (a) Vendor default passwords    — router defaults by OUI
          (b) ESSID-derived passwords     — ESSID + year/suffix combos
          (c) OSINT wordlist              — deeper ESSID tokenization + leet mutations
          (d) Cloud crack (optional)      — offload to remote GPU if configured

        Returns cracked key (str) or None.

        Call this BEFORE running the main wordlist attack.
        """
        from ..tools.hashcat import Hashcat

        log_info('SmartCrack', f'Starting quick-crack pass for {essid} ({bssid})')
        Color.pl('{+} {C}Smart crack: trying likely passwords first...{W}')

        # (a) Vendor defaults
        vendor_list = SmartCrack.generate_vendor_wordlist(bssid)
        if vendor_list:
            Color.pl('{+} {C}  Quick-crack: vendor defaults...{W}')
            cmd = Hashcat._build_base_command(
                hashcat_mode, hash_file,
                extra_args=[vendor_list]
            )
            key = Hashcat._run_hashcat_and_parse(cmd, show_command)
            try:
                os.remove(vendor_list)
            except OSError:
                pass
            if key:
                Color.pl('{+} {G}Cracked via vendor default password!{W}')
                return key

        # (b) ESSID-based candidates
        essid_list = SmartCrack.generate_essid_wordlist(essid, bssid)
        if essid_list:
            Color.pl('{+} {C}  Quick-crack: ESSID candidates...{W}')
            cmd = Hashcat._build_base_command(
                hashcat_mode, hash_file,
                extra_args=[essid_list]
            )
            key = Hashcat._run_hashcat_and_parse(cmd, show_command)
            try:
                os.remove(essid_list)
            except OSError:
                pass
            if key:
                Color.pl('{+} {G}Cracked via ESSID-based password!{W}')
                return key

        # (c) OSINT wordlist — deeper tokenization + leet mutations + business detection
        try:
            from ..util.osint_wordlist import OSINTWordlistGenerator
            Color.pl('{+} {C}  Quick-crack: OSINT wordlist (deep mutations)...{W}')
            osint_path = OSINTWordlistGenerator(essid=essid, bssid=bssid).generate()
            if osint_path:
                cmd = Hashcat._build_base_command(
                    hashcat_mode, hash_file,
                    extra_args=[osint_path]
                )
                key = Hashcat._run_hashcat_and_parse(cmd, show_command)
                try:
                    os.remove(osint_path)
                except OSError:
                    pass
                if key:
                    Color.pl('{+} {G}Cracked via OSINT wordlist!{W}')
                    return key
        except Exception as e:
            log_warning('SmartCrack', f'OSINT wordlist error: {e}')

        # (d) Cloud cracking — offload to remote GPU rig if configured
        try:
            from ..util.cloud_crack import CloudCrackClient
            client = CloudCrackClient.from_config()
            if client and client.is_available():
                Color.pl('{+} {C}  Quick-crack: offloading to cloud GPU rig...{W}')
                key = client.crack(hash_file, essid=essid, mode=hashcat_mode)
                if key:
                    Color.pl('{+} {G}Cracked via cloud GPU!{W}')
                    return key
        except Exception as e:
            log_debug('SmartCrack', f'Cloud crack error: {e}')

        Color.pl('{!} {O}Quick-crack pass failed — moving to main cracking pipeline{W}')
        return None

    # ──────────────────────────────────────────────────────────────────────────
    # 5. Background cracking thread
    # ──────────────────────────────────────────────────────────────────────────

    @staticmethod
    def crack_in_background(handshake, target_is_wpa3_sae=False, callback=None):
        """
        Launch hashcat cracking in a background daemon thread.

        This lets the main thread continue capturing the next target's handshake
        while the previous one is being cracked simultaneously.

        Args:
            handshake: Handshake object with .bssid, .essid, .capfile
            target_is_wpa3_sae: bool
            callback: optional callable(key) to call when/if cracked

        Returns:
            threading.Thread object (already started, daemon=True)
        """
        from ..tools.hashcat import Hashcat

        def _crack_worker():
            try:
                log_info('SmartCrack', f'Background crack started for {handshake.bssid}')
                key = Hashcat.crack_handshake(handshake, target_is_wpa3_sae)
                if key:
                    Color.pl(f'\n{{+}} {{G}}[Background] Cracked {handshake.essid}: {key}{{W}}')
                    if callback:
                        callback(key)
                else:
                    log_info('SmartCrack', f'Background crack: no password found for {handshake.bssid}')
            except Exception as e:
                log_warning('SmartCrack', f'Background crack error: {e}')

        t = threading.Thread(target=_crack_worker, name=f'crack-{handshake.bssid}')
        t.daemon = True
        t.start()
        log_info('SmartCrack', f'Background cracking thread started for {handshake.bssid}')
        Color.pl('{+} {C}Background cracking started for {G}%s{C} — continuing capture...{W}' % handshake.bssid)
        return t
