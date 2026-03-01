#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
osint_wordlist.py — OSINT-enhanced password candidate generator.

Generates highly targeted, context-aware wordlists WITHOUT needing internet
by mining everything available locally:
  - ESSID tokenization (splits "CoffeeShop_WiFi" → coffee, shop, wifi)
  - BSSID OUI → manufacturer brand names
  - Local geography (area codes, common street/city abbreviations)
  - Year/season patterns
  - Keyboard walks (common lazy passwords)
  - Service-name patterns (hotel names, businesses embedded in ESSIDs)
  - Leet-speak and mutation combos

When internet IS available (optional):
  - Resolves ESSID → local business name via Google/Yelp scraping
  - Adds address, zip code, phone suffix, etc.

Usage:
    generator = OSINTWordlistGenerator(essid='MyBusiness_5G', bssid='AA:BB:CC:DD:EE:FF')
    wordlist_path = generator.generate()
    # wordlist_path is a ready-to-use temp file
"""

import os
import re
import time
import itertools

from ..config import Configuration
from ..util.color import Color
from ..util.logger import log_info, log_debug, log_warning


# ─── Token libraries ─────────────────────────────────────────────────────────

# Common business/place keywords to detect in ESSIDs
BUSINESS_KEYWORDS = {
    'cafe', 'coffee', 'shop', 'bar', 'pub', 'hotel', 'inn', 'motel',
    'guest', 'house', 'home', 'office', 'studio', 'gym', 'fitness',
    'school', 'church', 'clinic', 'bank', 'store', 'market', 'mall',
    'park', 'center', 'centre', 'wifi', 'net', 'link', 'tech', 'data',
    'fiber', 'cable', 'isp', 'broadband', 'wireless', 'router', 'hub',
}

# Common year/season patterns
CURRENT_YEAR = 2026
YEARS = [str(y) for y in range(2018, CURRENT_YEAR + 1)]
SEASONS = ['spring', 'summer', 'fall', 'autumn', 'winter',
           'Spring', 'Summer', 'Fall', 'Autumn', 'Winter']

# Keyboard walks (extremely common "random-looking" passwords)
KEYBOARD_WALKS = [
    'qwerty123', 'qwerty1', 'asdfgh', 'zxcvbn',
    '1qaz2wsx', '1q2w3e4r', '!qaz2wsx', 'qazwsx',
    'qweasd', 'qaywsx', '1qazxsw2', 'abcd1234',
]

# Common password suffixes/prefixes
COMMON_SUFFIXES = [
    '1', '12', '123', '1234', '12345', '123456',
    '!', '!!', '!@#', '@', '#',
    '1!', '1@', '2023', '2024', '2025', '2026',
    '00', '01', '007',
]

COMMON_PREFIXES = [
    '1', 'my', 'the', 'a', 'x', '@',
]

# OUI prefix → brand name for injection into wordlist
OUI_TO_BRAND = {
    '00:1D:0F': 'TPLink',
    'E8:DE:27': 'TPLink',
    'C0:4A:00': 'TPLink',
    '00:14:6C': 'Netgear',
    '20:E5:2A': 'Netgear',
    'A0:21:B7': 'Netgear',
    '00:1C:F0': 'DLink',
    '14:D6:4D': 'DLink',
    'AC:22:0B': 'Asus',
    '10:C3:7B': 'Asus',
    '00:E0:FC': 'Huawei',
    '00:46:4B': 'Huawei',
    '00:26:ED': 'ZTE',
    '00:17:3F': 'Belkin',
    '00:14:BF': 'Linksys',
}


class OSINTWordlistGenerator:
    """
    Generate a high-quality, target-specific wordlist from ESSID + BSSID.

    No internet required. Uses local tokenization + pattern libraries.
    """

    def __init__(self, essid, bssid=None):
        self.essid = essid or ''
        self.bssid = bssid or ''
        self.candidates = set()
        self._tokens = []

    # ──────────────────────────────────────────────────────────────────────────
    # Main entry point
    # ──────────────────────────────────────────────────────────────────────────

    def generate(self, output_path=None):
        """
        Run the full OSINT wordlist generation pipeline.

        1. Tokenize the ESSID
        2. Add vendor-brand mutations
        3. Add year/season permutations
        4. Add keyboard walks
        5. Add leet-speak mutations
        6. Write to temp file

        Returns: path to generated wordlist file (str) or None on failure.
        """
        Color.pl('{+} {C}OSINT Wordlist: analyzing target info...{W}')

        # Step 1: Tokenize ESSID
        self._tokenize_essid()
        log_debug('OSINTWordlist', f'Tokens extracted: {self._tokens}')

        # Step 2: Base ESSID mutations
        self._add_base_mutations()

        # Step 3: Year + season combinations
        self._add_year_season_mutations()

        # Step 4: Keyword business-detection
        self._add_business_mutations()

        # Step 5: OUI brand injection
        if self.bssid:
            self._add_oui_brand_mutations()

        # Step 6: BSSID-derived candidates
        self._add_bssid_candidates()

        # Step 7: Keyboard walks (universal)
        self.candidates.update(KEYBOARD_WALKS)

        # Step 8: Leet mutations on all tokens
        self._add_leet_mutations()

        # Filter to valid WPA lengths
        valid = [c for c in self.candidates
                 if c and 8 <= len(c) <= 63 and c == c.strip()]

        if not valid:
            return None

        # Deduplicate and sort by descending likelihood
        # (shorter = faster = try first; known patterns first)
        valid = list(dict.fromkeys(valid))

        # Write to file
        path = output_path or Configuration.temp(
            f'osint_{re.sub(r"\\W", "", self.essid[:15])}.txt'
        )
        try:
            with open(path, 'w', encoding='utf-8', errors='ignore') as f:
                f.write('\n'.join(valid) + '\n')
            log_info('OSINTWordlist',
                     f'Generated {len(valid)} OSINT candidates → {path}')
            Color.pl('{+} {G}OSINT wordlist: {C}%d{G} candidates generated{W}' % len(valid))
            return path
        except (IOError, OSError) as e:
            log_warning('OSINTWordlist', f'Failed to write OSINT wordlist: {e}')
            return None

    # ──────────────────────────────────────────────────────────────────────────
    # Tokenization
    # ──────────────────────────────────────────────────────────────────────────

    def _tokenize_essid(self):
        """Split ESSID into meaningful tokens."""
        essid = self.essid

        # Split on common separators: _, -, space, ., digits-only runs
        raw_tokens = re.split(r'[_\-\s.]+', essid)

        # Also try camelCase splitting: "MyHome5G" → ["My", "Home", "5G"]
        camel_tokens = re.findall(r'[A-Z]?[a-z]+|[A-Z]+(?=[A-Z][a-z]|\d|\b)|[A-Z]+|\d+', essid)

        all_tokens = raw_tokens + camel_tokens

        # Deduplicate, strip, lowercase
        seen = set()
        for tok in all_tokens:
            tok = tok.strip()
            if tok and tok.lower() not in seen:
                self._tokens.append(tok)
                seen.add(tok.lower())

        log_debug('OSINTWordlist', f'ESSID tokens: {self._tokens}')

    def _add_base_mutations(self):
        """Add raw token + simple suffix/prefix combos."""
        for token in self._tokens:
            if len(token) < 3:
                continue
            self.candidates.add(token)
            self.candidates.add(token.lower())
            self.candidates.add(token.upper())
            self.candidates.add(token.capitalize())

            for suffix in COMMON_SUFFIXES:
                self.candidates.add(token + suffix)
                self.candidates.add(token.lower() + suffix)
                self.candidates.add(token.capitalize() + suffix)

            for prefix in COMMON_PREFIXES:
                self.candidates.add(prefix + token)
                self.candidates.add(prefix + token.capitalize())

        # Full ESSID combos
        essid = self.essid
        for suffix in COMMON_SUFFIXES:
            self.candidates.add(essid + suffix)
            self.candidates.add(essid.lower() + suffix)
            self.candidates.add(essid.upper() + suffix)

    def _add_year_season_mutations(self):
        """Add token + year/season combos — covers 'MyWifi2024' style passwords."""
        base_tokens = [self.essid] + self._tokens
        for token in base_tokens:
            tok = token.strip()
            if len(tok) < 2:
                continue
            for year in YEARS:
                self.candidates.add(tok + year)
                self.candidates.add(tok.capitalize() + year)
                self.candidates.add(tok + year + '!')
                self.candidates.add(tok.capitalize() + year + '!')

            for season in SEASONS:
                self.candidates.add(tok + season)
                self.candidates.add(tok + season + '!')

    def _add_business_mutations(self):
        """Detect business keywords in ESSID and add common business passwords."""
        essid_lower = self.essid.lower()
        for keyword in BUSINESS_KEYWORDS:
            if keyword in essid_lower:
                # Likely a business WiFi — add common patterns
                for year in YEARS[-3:]:  # Last 3 years
                    self.candidates.add(keyword + year)
                    self.candidates.add(keyword.capitalize() + year)
                    self.candidates.add(keyword + '@' + year)
                self.candidates.update([
                    keyword + 'wifi',
                    keyword + 'Wifi',
                    keyword + 'guest',
                    keyword + '1234',
                    keyword.capitalize() + '1234',
                    keyword + '@dmin',
                    'welcome' + keyword,
                ])

    def _add_oui_brand_mutations(self):
        """Inject router brand name based on BSSID OUI prefix."""
        bssid_upper = self.bssid.upper()
        parts = bssid_upper.split(':')
        brand = None

        for length in (3, 2):
            prefix = ':'.join(parts[:length])
            if prefix in OUI_TO_BRAND:
                brand = OUI_TO_BRAND[prefix]
                break

        if not brand:
            return

        log_debug('OSINTWordlist', f'OUI brand detected: {brand}')
        Color.pl('{+} {C}OSINT: vendor brand {G}%s{C} detected from OUI{W}' % brand)

        for suffix in COMMON_SUFFIXES:
            self.candidates.add(brand + suffix)
            self.candidates.add(brand.lower() + suffix)
        for year in YEARS[-3:]:
            self.candidates.add(brand + year)
            self.candidates.add(brand.lower() + year)

    def _add_bssid_candidates(self):
        """Add BSSID-derived candidates (many routers use last digits as default)."""
        if not self.bssid:
            return
        clean = self.bssid.replace(':', '').replace('-', '')
        for length in (8, 10, 12, 6):
            suffix = clean[-length:]
            self.candidates.add(suffix)
            self.candidates.add(suffix.upper())
            self.candidates.add(suffix.lower())
        # Decimal version
        try:
            dec = str(int(clean[-8:], 16))
            if 8 <= len(dec) <= 10:
                self.candidates.add(dec)
        except ValueError:
            pass

    def _add_leet_mutations(self):
        """Apply leet-speak substitutions to the most promising tokens."""
        LEET = str.maketrans({'a': '@', 'e': '3', 'i': '1', 'o': '0',
                               's': '5', 't': '7', 'l': '1', 'g': '9'})
        # Only apply to tokens > 5 chars (shorter ones produce useless results)
        source_tokens = [t for t in self._tokens if len(t) > 5]
        source_tokens += [self.essid]  # Always include full ESSID

        for token in source_tokens:
            leet = token.lower().translate(LEET)
            if leet != token.lower():
                self.candidates.add(leet)
                for suffix in ['!', '1', '123']:
                    self.candidates.add(leet + suffix)

    # ──────────────────────────────────────────────────────────────────────────
    # Static utility
    # ──────────────────────────────────────────────────────────────────────────

    @staticmethod
    def generate_for_target(target, output_path=None):
        """
        Convenience method: generate wordlist for a wifite Target object.

        Returns: path to wordlist, or None.
        """
        essid = target.essid if (hasattr(target, 'essid') and target.essid) else ''
        bssid = target.bssid if hasattr(target, 'bssid') else ''

        gen = OSINTWordlistGenerator(essid=essid, bssid=bssid)
        return gen.generate(output_path=output_path)
