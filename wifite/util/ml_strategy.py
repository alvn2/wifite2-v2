#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
ml_strategy.py — AI-Powered Attack Strategy Decision Engine

Instead of a static checklist (WPS → PMKID → Deauth), this module:
  1. Builds a feature vector from observed target properties
  2. Uses a decision tree / scoring model to predict the BEST attack
  3. Updates success/failure rates in a local SQLite database
  4. Adapts over time — learns from results across sessions

The model considers:
  - Encryption type (WPA2/WPA3/WEP/OPEN)
  - Has WPS? WPS version?
  - Number of clients currently connected
  - Signal strength (strong = better chance of fast handshake)
  - AP manufacturer (inferred from OUI)
  - ESSID pattern (business vs home vs ISP-default)
  - Time of day (office hours = more clients reconnecting)
  - Historical success rate for similar networks
  - Traffic volume (high traffic = handshake likely soon)

Attack options ranked by predicted success probability:
  'wps_pin'       - WPS PIN attack (requires WPS enabled)
  'wps_pixie'     - WPS Pixie Dust (fast, OUI-targeted)
  'pmkid'         - PMKID clientless (no deauth needed)
  'handshake'     - Classic WPA handshake via deauth
  'enterprise'    - 802.1X rogue RADIUS (corporate targets)
  'wep'           - WEP cracking (legacy targets)

Usage:
    brain = AttackBrain()
    strategy = brain.recommend(target)
    print(strategy.attack_type, strategy.confidence)
    # ... run attack ...
    brain.record_result(target, strategy.attack_type, success=True)
"""

import os
import re
import time
import json
import sqlite3
import hashlib
import threading
from datetime import datetime
from ..config import Configuration
from ..util.color import Color
from ..util.logger import log_info, log_debug, log_warning


# ─── Database setup ────────────────────────────────────────────────────────────
DB_PATH = os.path.expanduser('~/.wifite/ml_strategy.db')


def _init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute('''CREATE TABLE IF NOT EXISTS attack_history (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        bssid_hash  TEXT,
        enc_type    TEXT,
        has_wps     INTEGER,
        num_clients INTEGER,
        signal      INTEGER,
        oui_prefix  TEXT,
        essid_type  TEXT,
        hour_of_day INTEGER,
        attack_type TEXT,
        success     INTEGER,
        duration_s  REAL,
        timestamp   TEXT
    )''')
    conn.execute('''CREATE INDEX IF NOT EXISTS idx_attack_type ON attack_history(attack_type, success)''')
    conn.commit()
    conn.close()


# ─── Feature engineering helpers ──────────────────────────────────────────────

BUSINESS_ESSID_PATTERNS = re.compile(
    r'(corp|office|enterprise|hotel|airport|cafe|clinic|bank|school|'
    r'hospital|gov|govt|guest|employee|secure|staff|internal)',
    re.IGNORECASE
)

ISP_DEFAULT_PATTERNS = re.compile(
    r'(xfinity|att|comcast|spectrum|verizon|fios|centurylink|cox|'
    r'TP-Link|NETGEAR|DLink|ASUS|Huawei|ZTE|Linksys|Belkin)',
    re.IGNORECASE
)

# OUI → manufacturer for WPS pixie dust targeting
PIXIE_DUST_VULN_OUIS = {
    # Routers known vulnerable to WPS Pixie Dust
    '00:1D:0F', 'E8:DE:27', 'C0:4A:00',  # TP-Link
    '00:14:6C', '20:E5:2A',               # Netgear
    'AC:22:0B', '10:C3:7B',               # Asus
    '00:26:ED',                            # ZTE
}


def classify_essid(essid):
    if not essid:
        return 'unknown'
    if BUSINESS_ESSID_PATTERNS.search(essid):
        return 'business'
    if ISP_DEFAULT_PATTERNS.search(essid):
        return 'isp_default'
    if re.match(r'^[\w\d]{8,}$', essid):
        return 'generic'
    return 'home'


# ─── Attack recommendation ─────────────────────────────────────────────────────

class AttackRecommendation:
    """Represents the model's attack recommendation."""

    def __init__(self, attack_type, confidence, reasoning):
        self.attack_type = attack_type
        self.confidence = confidence    # 0.0 – 1.0
        self.reasoning = reasoning      # Human-readable explanation

    def __repr__(self):
        return f'<Recommend: {self.attack_type} ({self.confidence:.0%}) — {self.reasoning}>'

    def display(self):
        bar = '█' * int(self.confidence * 20) + '░' * (20 - int(self.confidence * 20))
        Color.pl(f'{{+}} {{C}}ML Strategy: {{G}}{self.attack_type}{{W}} '
                 f'[{bar}] {{G}}{self.confidence:.0%}{{W}}')
        Color.pl(f'  {{O}}Reasoning: {{W}}{self.reasoning}')


class AttackBrain:
    """
    Reinforcement-learning-inspired attack strategy selector.
    Uses a scoring model + historical SQLite records to make decisions 
    that improve over time.
    """

    def __init__(self):
        _init_db()
        self._lock = threading.Lock()
        self._session_results = []  # In-memory log for this session

    # ──────────────────────────────────────────────────────────────────────────
    # Main API
    # ──────────────────────────────────────────────────────────────────────────

    def recommend(self, target):
        """
        Analyze target and return the best attack recommendation.

        Args:
            target: wifite Target object

        Returns: AttackRecommendation
        """
        features = self._extract_features(target)
        scores = self._score_attacks(features)

        # Load historical success rates to adjust scores
        hist = self._get_historical_rates()
        for attack_type, hist_rate in hist.items():
            if attack_type in scores:
                # Bayesian blend: 70% model + 30% historical
                scores[attack_type] = 0.7 * scores[attack_type] + 0.3 * hist_rate

        # Pick best attack
        best = max(scores, key=scores.get)
        confidence = scores[best]
        reasoning = self._explain(features, best, scores)

        rec = AttackRecommendation(best, confidence, reasoning)
        log_info('AttackBrain', f'Recommended: {best} ({confidence:.0%}) for {target.essid}')
        return rec

    def record_result(self, target, attack_type, success, duration_s=0):
        """
        Record attack outcome to improve future decisions.

        Args:
            target: wifite Target object
            attack_type: str attack type used
            success: bool
            duration_s: float seconds taken
        """
        features = self._extract_features(target)
        bssid_hash = hashlib.sha256(target.bssid.encode()).hexdigest()[:16]

        row = {
            'bssid_hash':  bssid_hash,
            'enc_type':    features['enc_type'],
            'has_wps':     int(features['has_wps']),
            'num_clients': features['num_clients'],
            'signal':      features['signal'],
            'oui_prefix':  features['oui_prefix'],
            'essid_type':  features['essid_type'],
            'hour_of_day': features['hour'],
            'attack_type': attack_type,
            'success':     int(success),
            'duration_s':  duration_s,
            'timestamp':   datetime.utcnow().isoformat(),
        }

        try:
            conn = sqlite3.connect(DB_PATH)
            conn.execute('''INSERT INTO attack_history
                (bssid_hash, enc_type, has_wps, num_clients, signal, oui_prefix,
                 essid_type, hour_of_day, attack_type, success, duration_s, timestamp)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)''',
                list(row.values()))
            conn.commit()
            conn.close()
            self._session_results.append(row)
            log_info('AttackBrain', f'Recorded: {attack_type} success={success} ({duration_s:.1f}s)')
        except Exception as e:
            log_warning('AttackBrain', f'DB write error: {e}')

    def session_summary(self):
        """Print summary of this session's results."""
        if not self._session_results:
            Color.pl('{+} {O}ML Brain: no results recorded this session{W}')
            return

        total = len(self._session_results)
        wins  = sum(1 for r in self._session_results if r['success'])
        Color.pl(f'\n{{+}} {{G}}ML Brain session: {{C}}{wins}/{total}{{G}} attacks successful{{W}}')

        by_type = {}
        for r in self._session_results:
            t = r['attack_type']
            if t not in by_type:
                by_type[t] = {'n': 0, 'wins': 0}
            by_type[t]['n'] += 1
            by_type[t]['wins'] += r['success']

        for attack_type, stats in by_type.items():
            rate = stats['wins'] / stats['n']
            bar = '█' * int(rate * 10)
            Color.pl(f'  {attack_type:15s} {bar:10s} {rate:.0%} ({stats["wins"]}/{stats["n"]})')

    # ──────────────────────────────────────────────────────────────────────────
    # Feature extraction
    # ──────────────────────────────────────────────────────────────────────────

    def _extract_features(self, target):
        """Build feature dictionary from a Target object."""
        enc = getattr(target, 'encryption', '') or ''
        enc_lower = enc.lower()

        bssid = getattr(target, 'bssid', '') or ''
        oui = ':'.join(bssid.upper().split(':')[:3]) if ':' in bssid else ''

        clients = getattr(target, 'clients', []) or []
        signal = getattr(target, 'power', -100) or -100
        wps = getattr(target, 'wps', None)
        essid = getattr(target, 'essid', '') or ''

        return {
            'enc_type':    ('wpa3' if 'wpa3' in enc_lower else
                           'wpa2' if 'wpa2' in enc_lower else
                           'wpa'  if 'wpa'  in enc_lower else
                           'wep'  if 'wep'  in enc_lower else 'open'),
            'has_wps':     wps is not None and str(wps).lower() not in ('false', 'none', ''),
            'wps_version': str(wps) if wps else None,
            'num_clients': len(clients),
            'signal':      signal,
            'oui_prefix':  oui,
            'is_pixie_vuln': oui in PIXIE_DUST_VULN_OUIS,
            'essid_type':  classify_essid(essid),
            'hour':        datetime.now().hour,
            'is_office_hours': 8 <= datetime.now().hour <= 18,
        }

    # ──────────────────────────────────────────────────────────────────────────
    # Scoring model
    # ──────────────────────────────────────────────────────────────────────────

    def _score_attacks(self, f):
        """
        Score each attack type based on features.
        Returns dict of {attack_type: score (0.0-1.0)}.
        """
        scores = {}

        # ── WPS Pixie Dust: best when WPS enabled AND OUI is known-vulnerable ─
        if f['has_wps']:
            if f['is_pixie_vuln']:
                scores['wps_pixie'] = 0.90  # Very high — fast and decisive
            else:
                scores['wps_pixie'] = 0.55  # WPS present but OUI not known-vuln

            # WPS PIN: slower but works when pixie fails
            scores['wps_pin'] = 0.40 if f['is_pixie_vuln'] else 0.50

        # ── PMKID: excellent for WPA2 without waiting for clients ─────────────
        if f['enc_type'] in ('wpa2', 'wpa'):
            base = 0.70
            # More clients = AP is busier = PMKID more likely to respond
            client_bonus = min(0.15, f['num_clients'] * 0.03)
            # Strong signal = reliable capture
            signal_bonus = 0.10 if f['signal'] > -65 else 0.0
            scores['pmkid'] = base + client_bonus + signal_bonus

        # ── Classic Handshake: needs clients, works on all WPA ────────────────
        if f['enc_type'] in ('wpa2', 'wpa', 'wpa3'):
            base = 0.55
            if f['num_clients'] > 0:
                base += min(0.25, f['num_clients'] * 0.08)
            if f['is_office_hours']:
                base += 0.10  # More likely to reconnect during business hours
            if f['enc_type'] == 'wpa3':
                base *= 0.6   # WPA3 makes this harder
            scores['handshake'] = min(0.92, base)

        # ── Enterprise / 802.1X: business ESSID patterns ──────────────────────
        if f['essid_type'] == 'business':
            scores['enterprise'] = 0.65 if f['num_clients'] > 0 else 0.35

        # ── WEP: legacy, instant crack but rare ───────────────────────────────
        if f['enc_type'] == 'wep':
            scores = {'wep': 0.98}  # Almost guaranteed — WEP is broken

        # ── Open network: nothing to crack ────────────────────────────────────
        if f['enc_type'] == 'open':
            scores = {}

        # Apply signal penalty to all attacks (too weak = can't capture)
        if f['signal'] < -85:
            for k in scores:
                scores[k] *= 0.6

        return {k: min(1.0, v) for k, v in scores.items()} if scores else {'pmkid': 0.3}

    # ──────────────────────────────────────────────────────────────────────────
    # Historical data
    # ──────────────────────────────────────────────────────────────────────────

    def _get_historical_rates(self):
        """Query SQLite for success rates by attack type."""
        try:
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.execute('''
                SELECT attack_type, AVG(success) as rate, COUNT(*) as n
                FROM attack_history
                GROUP BY attack_type
                HAVING n >= 5
            ''')
            rates = {row[0]: row[1] for row in cursor.fetchall()}
            conn.close()
            return rates
        except Exception:
            return {}

    # ──────────────────────────────────────────────────────────────────────────
    # Explanation
    # ──────────────────────────────────────────────────────────────────────────

    def _explain(self, features, best, scores):
        """Generate human-readable reasoning string."""
        reasons = []

        if best == 'wps_pixie':
            reasons.append('WPS enabled + vulnerable OUI → Pixie Dust likely instant')
        elif best == 'pmkid':
            reasons.append('WPA2 AP → PMKID clientless (no deauth needed)')
            if features['num_clients'] > 0:
                reasons.append(f'{features["num_clients"]} client(s) online')
        elif best == 'handshake':
            reasons.append(f'{features["num_clients"]} client(s) → deauth + capture')
            if features['is_office_hours']:
                reasons.append('office hours — frequent reconnects expected')
        elif best == 'enterprise':
            reasons.append('business ESSID pattern — trying rogue RADIUS')
        elif best == 'wep':
            reasons.append('WEP detected — guaranteed crack')

        if features['signal'] < -75:
            reasons.append(f'weak signal ({features["signal"]}dBm) — may struggle')

        # Runner-up
        alts = sorted(scores.items(), key=lambda x: x[1], reverse=True)
        if len(alts) > 1 and alts[1][0] != best:
            reasons.append(f'fallback: {alts[1][0]} ({alts[1][1]:.0%})')

        return '; '.join(reasons) if reasons else 'Default heuristic'
