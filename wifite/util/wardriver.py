#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
wardriver.py — GPS Wardriving with SQLite DB + Live Heatmap

Logs discovered networks with GPS coordinates to a SQLite database.
Compatible with:
  - USB GPS dongles (gpsd daemon)
  - Raspberry Pi GPS HATs
  - Any NMEA-compatible GPS device
  - Phone GPS over USB/Bluetooth (using GPS2IP app)
  - Simulated GPS (for testing without hardware)

Database schema:
  networks(id, bssid, essid, encryption, channel, signal, lat, lon,
           first_seen, last_seen, cracked, password, wps)

The web map (warmap.html) reads from /api/networks and renders:
  - Colored markers: RED=open, ORANGE=WEP, YELLOW=WPA, GREEN=cracked
  - Heatmap layer showing Wi-Fi density
  - Popup with BSSID, ESSID, encryption, signal, status
  - Live-updating via polling

Usage:
    gps = GPSSource.auto_detect()
    wardriver = Wardriver(gps_source=gps)
    wardriver.log_target(target)           # Call in scan loop
    wardriver.start_map_server(port=8081)  # Open browser to http://device:8081
"""

import os
import re
import time
import json
import sqlite3
import threading
import subprocess
from datetime import datetime
from ..config import Configuration
from ..util.color import Color
from ..util.logger import log_info, log_debug, log_warning


# ─── Database path ────────────────────────────────────────────────────────────
WARDRIVER_DB = os.path.expanduser('~/.wifite/wardriver.db')


def _init_wardriver_db(db_path=WARDRIVER_DB):
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.execute('''CREATE TABLE IF NOT EXISTS networks (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        bssid       TEXT UNIQUE,
        essid       TEXT,
        encryption  TEXT,
        channel     TEXT,
        signal      INTEGER,
        lat         REAL,
        lon         REAL,
        accuracy    REAL,
        first_seen  TEXT,
        last_seen   TEXT,
        cracked     INTEGER DEFAULT 0,
        password    TEXT,
        wps         TEXT
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_bssid ON networks(bssid)')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_latlon ON networks(lat, lon)')
    conn.commit()
    conn.close()


# ─── GPS source ────────────────────────────────────────────────────────────────

class GPSFix:
    """A single GPS location fix."""
    def __init__(self, lat, lon, altitude=0, accuracy=10, speed=0, timestamp=None):
        self.lat = lat
        self.lon = lon
        self.altitude = altitude
        self.accuracy = accuracy     # meters
        self.speed = speed           # km/h
        self.timestamp = timestamp or datetime.utcnow().isoformat()
        self.valid = abs(lat) > 0.001 and abs(lon) > 0.001

    def __repr__(self):
        return f'<GPS {self.lat:.6f},{self.lon:.6f} ±{self.accuracy}m>'


class GPSSource:
    """Abstract GPS source. Subclasses implement get_fix()."""

    def get_fix(self): raise NotImplementedError
    def is_available(self): return False

    @classmethod
    def auto_detect(cls):
        """Try GPS sources in order: gpsd, NMEA serial, simulated."""
        for source_cls in (GpsdSource, NMEASource, SimulatedGPS):
            try:
                s = source_cls()
                if s.is_available():
                    fix = s.get_fix()
                    if fix:
                        Color.pl(f'{{+}} {{G}}GPS source: {{C}}{source_cls.__name__}{{W}}')
                        return s
            except Exception:
                continue
        Color.pl('{!} {O}No GPS hardware found — wardriving without coordinates{W}')
        return SimulatedGPS()     # Fallback: no-op


class GpsdSource(GPSSource):
    """GPS via gpsd daemon (apt install gpsd gpsd-clients)."""

    def is_available(self):
        try:
            import gps
            self._session = gps.gps(mode=gps.WATCH_ENABLE)
            return True
        except ImportError:
            return False
        except Exception:
            return False

    def get_fix(self):
        try:
            import gps
            report = self._session.next()
            if getattr(report, 'mode', 0) >= 2:
                return GPSFix(
                    lat=report.lat, lon=report.lon,
                    altitude=getattr(report, 'alt', 0),
                    accuracy=getattr(report, 'epx', 10),
                    speed=getattr(report, 'speed', 0) * 3.6,
                )
        except Exception as e:
            log_debug('GPS', f'gpsd error: {e}')
        return None


class NMEASource(GPSSource):
    """GPS via USB NMEA serial device (/dev/ttyUSB0 or /dev/ttyACM0)."""

    BAUD = 9600
    DEVICES = ['/dev/ttyUSB0', '/dev/ttyUSB1', '/dev/ttyACM0', '/dev/ttyAMA0']

    def __init__(self):
        self._port = None
        self._ser = None
        for dev in self.DEVICES:
            if os.path.exists(dev):
                self._port = dev
                break

    def is_available(self):
        if not self._port:
            return False
        try:
            import serial
            self._ser = serial.Serial(self._port, self.BAUD, timeout=2)
            return True
        except Exception:
            return False

    def get_fix(self):
        if not self._ser:
            return None
        try:
            for _ in range(20):
                line = self._ser.readline().decode('ascii', errors='ignore').strip()
                if line.startswith('$GPGGA') or line.startswith('$GPRMC'):
                    return self._parse_nmea(line)
        except Exception as e:
            log_debug('GPS', f'NMEA error: {e}')
        return None

    def _parse_nmea(self, sentence):
        """Parse NMEA GPGGA or GPRMC sentence."""
        try:
            parts = sentence.split(',')
            if parts[0] in ('$GPGGA', '$GNGGA'):
                if parts[6] == '0':  # No fix
                    return None
                lat = self._deg_min_to_dd(parts[2], parts[3])
                lon = self._deg_min_to_dd(parts[4], parts[5])
                alt = float(parts[9]) if parts[9] else 0
                return GPSFix(lat=lat, lon=lon, altitude=alt)
            elif parts[0] in ('$GPRMC', '$GNRMC'):
                if parts[2] != 'A':  # Not active
                    return None
                lat = self._deg_min_to_dd(parts[3], parts[4])
                lon = self._deg_min_to_dd(parts[5], parts[6])
                speed = float(parts[7]) * 1.852 if parts[7] else 0  # knots → km/h
                return GPSFix(lat=lat, lon=lon, speed=speed)
        except Exception as e:
            log_debug('GPS', f'NMEA parse error: {e}')
        return None

    @staticmethod
    def _deg_min_to_dd(value, direction):
        """Convert NMEA degree-minutes to decimal degrees."""
        if not value:
            return 0.0
        v = float(value)
        degrees = int(v / 100)
        minutes = v - degrees * 100
        dd = degrees + minutes / 60
        if direction in ('S', 'W'):
            dd = -dd
        return dd


class SimulatedGPS(GPSSource):
    """Fake GPS — returns None (no coordinates). Used as fallback."""

    def is_available(self): return True

    def get_fix(self): return None  # No location


# ─── Main Wardriver class ──────────────────────────────────────────────────────

class Wardriver:
    """
    Records discovered networks + GPS coordinates to SQLite.
    Provides data to the warmap web interface.
    """

    def __init__(self, gps_source=None, db_path=WARDRIVER_DB):
        self.gps = gps_source or SimulatedGPS()
        self.db_path = db_path
        self._current_fix = None
        self._lock = threading.Lock()
        self._stats = {'logged': 0, 'updated': 0, 'cracked': 0}
        _init_wardriver_db(db_path)
        self._start_gps_thread()

    def _start_gps_thread(self):
        """Continuously update GPS fix in background."""
        def _poll():
            while True:
                try:
                    fix = self.gps.get_fix()
                    if fix and fix.valid:
                        with self._lock:
                            self._current_fix = fix
                except Exception:
                    pass
                time.sleep(2)

        t = threading.Thread(target=_poll, daemon=True, name='gps-poll')
        t.start()

    def get_current_fix(self):
        with self._lock:
            return self._current_fix

    # ──────────────────────────────────────────────────────────────────────────
    # Network logging
    # ──────────────────────────────────────────────────────────────────────────

    def log_target(self, target):
        """
        Log a discovered network to the database.
        Call this for every target found during scanning.
        """
        fix = self.get_current_fix()
        lat = fix.lat if fix else None
        lon = fix.lon if fix else None
        accuracy = fix.accuracy if fix else None

        bssid = getattr(target, 'bssid', '')
        essid = getattr(target, 'essid', '') or '<hidden>'
        enc   = getattr(target, 'encryption', '')
        ch    = str(getattr(target, 'channel', ''))
        sig   = getattr(target, 'power', -100) or -100
        wps   = str(getattr(target, 'wps', '')) or None
        now   = datetime.utcnow().isoformat()

        try:
            conn = sqlite3.connect(self.db_path)
            # Upsert: insert new or update existing
            existing = conn.execute(
                'SELECT id FROM networks WHERE bssid=?', (bssid,)).fetchone()

            if existing:
                conn.execute('''UPDATE networks SET
                    signal=MAX(signal,?), last_seen=?, essid=?, channel=?,
                    wps=COALESCE(wps,?), lat=COALESCE(?,lat), lon=COALESCE(?,lon)
                    WHERE bssid=?''',
                    (sig, now, essid, ch, wps, lat, lon, bssid))
                self._stats['updated'] += 1
            else:
                conn.execute('''INSERT INTO networks
                    (bssid, essid, encryption, channel, signal, lat, lon, accuracy,
                     first_seen, last_seen, wps)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)''',
                    (bssid, essid, enc, ch, sig, lat, lon, accuracy, now, now, wps))
                self._stats['logged'] += 1
                log_debug('Wardriver', f'Logged: {essid} ({bssid}) @ {lat},{lon}')

            conn.commit()
            conn.close()
        except Exception as e:
            log_warning('Wardriver', f'DB error: {e}')

    def mark_cracked(self, bssid, password):
        """Mark a network as cracked in the database."""
        try:
            conn = sqlite3.connect(self.db_path)
            conn.execute(
                'UPDATE networks SET cracked=1, password=? WHERE bssid=?',
                (password, bssid))
            conn.commit()
            conn.close()
            self._stats['cracked'] += 1
            log_info('Wardriver', f'Marked cracked: {bssid}')
        except Exception as e:
            log_warning('Wardriver', f'DB error marking crack: {e}')

    def get_all_networks(self):
        """Fetch all logged networks as list of dicts (for API/export)."""
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            rows = conn.execute('SELECT * FROM networks ORDER BY signal DESC').fetchall()
            conn.close()
            return [dict(row) for row in rows]
        except Exception as e:
            log_warning('Wardriver', f'DB read error: {e}')
            return []

    def export_kml(self, output_path=None):
        """Export networks as KML file for Google Maps / GPS devices."""
        networks = self.get_all_networks()
        output_path = output_path or os.path.expanduser('~/.wifite/wardriver.kml')

        kml = ['<?xml version="1.0" encoding="UTF-8"?>',
               '<kml xmlns="http://www.opengis.net/kml/2.2">',
               '<Document><name>Wifite2 Wardriving</name>']

        for n in networks:
            if n['lat'] is None or n['lon'] is None:
                continue
            color = ('ff00ff00' if n['cracked'] else
                     'ff0000ff' if 'WEP' in (n['encryption'] or '') else
                     'ff00ffff')
            kml.append(f'''<Placemark>
  <name>{n["essid"]}</name>
  <description>BSSID: {n["bssid"]} | Enc: {n["encryption"]} | Signal: {n["signal"]}dBm{" | PSK: " + n["password"] if n["cracked"] else ""}</description>
  <Point><coordinates>{n["lon"]},{n["lat"]},0</coordinates></Point>
</Placemark>''')

        kml.append('</Document></kml>')
        with open(output_path, 'w') as f:
            f.write('\n'.join(kml))
        Color.pl(f'{{+}} {{G}}KML exported: {{C}}{output_path}{{W}} ({len(networks)} networks)')
        return output_path

    def export_csv(self, output_path=None):
        """Export to CSV for Wigle.net upload or analysis."""
        import csv
        networks = self.get_all_networks()
        output_path = output_path or os.path.expanduser('~/.wifite/wardriver.csv')
        with open(output_path, 'w', newline='') as f:
            if networks:
                w = csv.DictWriter(f, fieldnames=networks[0].keys())
                w.writeheader()
                w.writerows(networks)
        Color.pl(f'{{+}} {{G}}CSV exported: {{C}}{output_path}{{W}}')
        return output_path

    def status(self):
        """Print wardriving stats."""
        fix = self.get_current_fix()
        loc = f'{fix.lat:.4f},{fix.lon:.4f}' if fix else 'No GPS fix'
        Color.pl(f'{{+}} {{G}}Wardriving: {{C}}{self._stats["logged"]}{{G}} new, '
                 f'{{C}}{self._stats["updated"]}{{G}} updated, '
                 f'{{C}}{self._stats["cracked"]}{{G}} cracked | GPS: {{C}}{loc}{{W}}')

    # ──────────────────────────────────────────────────────────────────────────
    # Built-in map server
    # ──────────────────────────────────────────────────────────────────────────

    def start_map_server(self, port=8081, open_browser=True):
        """
        Serve the wardriving heatmap via a lightweight HTTP server.
        Opens in default browser automatically.
        """
        import http.server
        import socketserver
        wardriver = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args): pass  # Suppress default logging

            def do_GET(self):
                if self.path == '/api/networks':
                    data = json.dumps({'networks': wardriver.get_all_networks()})
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Access-Control-Allow-Origin', '*')
                    self.end_headers()
                    self.wfile.write(data.encode())
                elif self.path == '/' or self.path == '/warmap':
                    # Serve the embedded map HTML
                    web_path = os.path.join(
                        os.path.dirname(__file__), '..', 'ui', 'web', 'warmap.html')
                    if os.path.exists(web_path):
                        self.send_response(200)
                        self.send_header('Content-Type', 'text/html')
                        self.end_headers()
                        self.wfile.write(open(web_path, 'rb').read())
                    else:
                        self.send_response(404)
                        self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

        def _serve():
            with socketserver.TCPServer(('', port), Handler) as srv:
                srv.allow_reuse_address = True
                Color.pl(f'{{+}} {{G}}Warmap server: {{C}}http://localhost:{port}{{W}}')
                srv.serve_forever()

        t = threading.Thread(target=_serve, daemon=True, name='warmap-server')
        t.start()

        if open_browser:
            time.sleep(0.5)
            import webbrowser
            webbrowser.open(f'http://localhost:{port}')

        return t
