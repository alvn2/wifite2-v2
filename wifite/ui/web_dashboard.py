#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
web_dashboard.py — FastAPI backend for the Wifite2 live web dashboard.

Architecture:
  - FastAPI app exposing REST API + WebSocket for live updates
  - In-memory state store (targets, attacks, results, logs)
  - WebSocket broadcast for real-time terminal output to the browser
  - Static HTML/JS served from wifite/ui/web/ directory

Run the dashboard:
    python -m wifite --web [--web-port 8080] [--web-host 0.0.0.0]

Then open http://<device-ip>:8080 from any browser (phone, tablet, laptop).
"""

import os
import json
import time
import asyncio
import threading
from datetime import datetime
from typing import Optional, List, Dict, Any

try:
    from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
    from fastapi.staticfiles import StaticFiles
    from fastapi.responses import HTMLResponse, JSONResponse
    import uvicorn
    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False

from ..util.color import Color
from ..util.logger import log_info, log_warning
from ..config import Configuration


# ─── In-memory state store ────────────────────────────────────────────────────

class DashboardState:
    """Thread-safe state container shared between the scanner/attack threads and the API."""

    def __init__(self):
        self.lock = threading.Lock()
        self.targets: List[Dict] = []
        self.active_attacks: Dict[str, Dict] = {}    # bssid → attack info
        self.results: List[Dict] = []                 # cracked networks
        self.logs: List[Dict] = []                    # log messages (last 500)
        self.scan_status: str = 'idle'               # 'idle' | 'scanning' | 'attacking'
        self.interface: str = ''
        self.start_time: float = time.time()
        self._websockets: List['WebSocket'] = []
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    # ── Target management ─────────────────────────────────────────────────────

    def update_targets(self, targets_list):
        """Update the target list from scanner."""
        with self.lock:
            self.targets = [self._target_to_dict(t) for t in targets_list]
        self._broadcast_sync({'type': 'targets', 'data': self.targets})

    def _target_to_dict(self, t) -> Dict:
        """Convert a wifite Target to a JSON-serializable dict."""
        return {
            'bssid': getattr(t, 'bssid', ''),
            'essid': getattr(t, 'essid', '<hidden>'),
            'channel': str(getattr(t, 'channel', '?')),
            'signal': getattr(t, 'signal', -100),
            'encryption': getattr(t, 'encryption', '?'),
            'clients': len(getattr(t, 'clients', [])),
            'wps': str(getattr(t, 'wps', 'N/A')),
            'power': getattr(t, 'power', 0),
        }

    # ── Attack management ─────────────────────────────────────────────────────

    def start_attack(self, bssid, essid, attack_type):
        with self.lock:
            self.active_attacks[bssid] = {
                'bssid': bssid,
                'essid': essid,
                'attack_type': attack_type,
                'status': 'running',
                'started_at': datetime.utcnow().isoformat(),
                'progress': 0,
            }
        self._broadcast_sync({'type': 'attack_started',
                              'data': self.active_attacks[bssid]})

    def update_attack_progress(self, bssid, progress: float, status: str = ''):
        with self.lock:
            if bssid in self.active_attacks:
                self.active_attacks[bssid]['progress'] = progress
                if status:
                    self.active_attacks[bssid]['status'] = status
        self._broadcast_sync({'type': 'attack_progress',
                              'data': {'bssid': bssid, 'progress': progress, 'status': status}})

    def finish_attack(self, bssid, success: bool, password: Optional[str] = None):
        with self.lock:
            if bssid in self.active_attacks:
                atk = self.active_attacks.pop(bssid)
                atk['status'] = 'cracked' if success else 'failed'
                atk['finished_at'] = datetime.utcnow().isoformat()
                if password:
                    atk['password'] = password
                    self.results.append(atk)
        self._broadcast_sync({'type': 'attack_finished',
                              'data': {'bssid': bssid, 'cracked': success, 'password': password}})

    # ── Log management ────────────────────────────────────────────────────────

    def add_log(self, message: str, level: str = 'info'):
        entry = {
            'time': datetime.utcnow().isoformat(),
            'level': level,
            'message': message,
        }
        with self.lock:
            self.logs.append(entry)
            if len(self.logs) > 500:
                self.logs = self.logs[-500:]
        self._broadcast_sync({'type': 'log', 'data': entry})

    # ── WebSocket management ──────────────────────────────────────────────────

    def register_ws(self, ws):
        with self.lock:
            self._websockets.append(ws)

    def unregister_ws(self, ws):
        with self.lock:
            if ws in self._websockets:
                self._websockets.remove(ws)

    def set_loop(self, loop):
        self._loop = loop

    def _broadcast_sync(self, msg: dict):
        """Thread-safe broadcast from non-async context."""
        if not self._websockets:
            return
        message = json.dumps(msg)
        if self._loop and self._loop.is_running():
            asyncio.run_coroutine_threadsafe(
                self._broadcast_async(message), self._loop
            )

    async def _broadcast_async(self, message: str):
        dead = []
        for ws in list(self._websockets):
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.unregister_ws(ws)

    def get_snapshot(self) -> Dict:
        """Return full state snapshot for new connections."""
        with self.lock:
            return {
                'targets': self.targets,
                'active_attacks': list(self.active_attacks.values()),
                'results': self.results,
                'logs': self.logs[-50:],
                'scan_status': self.scan_status,
                'interface': self.interface,
                'uptime': int(time.time() - self.start_time),
            }


# ── Singleton state ────────────────────────────────────────────────────────────
dashboard_state = DashboardState()


# ─── FastAPI application ───────────────────────────────────────────────────────

def create_app():
    if not FASTAPI_AVAILABLE:
        return None

    app = FastAPI(
        title='Wifite2 Dashboard',
        description='Real-time WiFi auditing dashboard',
        version='2026.1',
    )

    # Serve static web files
    web_static = os.path.join(os.path.dirname(__file__), '..', 'ui', 'web')
    if os.path.isdir(web_static):
        app.mount('/static', StaticFiles(directory=web_static), name='static')

    # ── REST endpoints ────────────────────────────────────────────────────────

    @app.get('/', response_class=HTMLResponse)
    async def root():
        """Serve the dashboard HTML."""
        index_path = os.path.join(web_static, 'index.html')
        if os.path.exists(index_path):
            return open(index_path).read()
        return '<h1>Wifite2 Dashboard</h1><p>index.html not found</p>'

    @app.get('/api/state')
    async def get_state():
        return JSONResponse(dashboard_state.get_snapshot())

    @app.get('/api/targets')
    async def get_targets():
        return JSONResponse({'targets': dashboard_state.targets})

    @app.get('/api/results')
    async def get_results():
        return JSONResponse({'results': dashboard_state.results})

    @app.post('/api/attack/{bssid}')
    async def trigger_attack(bssid: str, body: dict = {}):
        """Trigger attack on a specific target (called from dashboard)."""
        dashboard_state.add_log(f'Attack requested: {bssid}', 'info')
        # The actual attack is managed by the main wifite loop
        # This just marks it as queued so the loop picks it up
        if not hasattr(Configuration, '_queued_attacks'):
            Configuration._queued_attacks = []
        Configuration._queued_attacks.append(bssid)
        return JSONResponse({'status': 'queued', 'bssid': bssid})

    @app.post('/api/scan/start')
    async def start_scan():
        dashboard_state.scan_status = 'scanning'
        dashboard_state.add_log('Scan started from dashboard', 'info')
        return JSONResponse({'status': 'scanning'})

    @app.post('/api/scan/stop')
    async def stop_scan():
        dashboard_state.scan_status = 'idle'
        dashboard_state.add_log('Scan stopped from dashboard', 'info')
        return JSONResponse({'status': 'stopped'})

    # ── WebSocket endpoint ────────────────────────────────────────────────────

    @app.websocket('/ws')
    async def websocket_endpoint(ws: WebSocket):
        await ws.accept()
        dashboard_state.register_ws(ws)
        dashboard_state.set_loop(asyncio.get_event_loop())

        try:
            # Send full state on connect
            snapshot = dashboard_state.get_snapshot()
            await ws.send_text(json.dumps({'type': 'snapshot', 'data': snapshot}))

            # Keep alive — just receive messages (client sends ping or commands)
            while True:
                try:
                    msg = await asyncio.wait_for(ws.receive_text(), timeout=30)
                    cmd = json.loads(msg)
                    if cmd.get('type') == 'ping':
                        await ws.send_text(json.dumps({'type': 'pong'}))
                except asyncio.TimeoutError:
                    await ws.send_text(json.dumps({'type': 'ping'}))

        except WebSocketDisconnect:
            dashboard_state.unregister_ws(ws)
        except Exception:
            dashboard_state.unregister_ws(ws)

    return app


# ─── Runner ───────────────────────────────────────────────────────────────────

_server_thread: Optional[threading.Thread] = None
_server = None


def start_dashboard(host='0.0.0.0', port=8080, open_browser=False):
    """
    Start the web dashboard in a background thread.

    Args:
        host: Listen address (0.0.0.0 = all interfaces, accessible from phone)
        port: TCP port (default 8080)
        open_browser: If True, open browser on the local machine

    Returns: True if started successfully, False if FastAPI not installed.
    """
    global _server_thread, _server

    if not FASTAPI_AVAILABLE:
        Color.pl('{!} {O}Web dashboard requires: {C}pip install fastapi uvicorn{W}')
        return False

    app = create_app()
    if app is None:
        return False

    config = uvicorn.Config(app, host=host, port=port, log_level='warning')
    _server = uvicorn.Server(config)

    def _run():
        _server.run()

    _server_thread = threading.Thread(target=_run, name='wifite-dashboard')
    _server_thread.daemon = True
    _server_thread.start()

    time.sleep(0.5)  # Give uvicorn a moment to start

    local_ip = _get_local_ip()
    Color.pl(f'{{+}} {{G}}Dashboard started:{{W}}')
    Color.pl(f'  {{C}}Local:   {{G}}http://localhost:{port}{{W}}')
    Color.pl(f'  {{C}}Network: {{G}}http://{local_ip}:{port}{{W}}')
    Color.pl(f'  {{O}}Open from any device on the same network!{{W}}')
    log_info('Dashboard', f'Started on {host}:{port}')

    if open_browser:
        import webbrowser
        webbrowser.open(f'http://localhost:{port}')

    return True


def stop_dashboard():
    global _server
    if _server:
        _server.should_exit = True
        log_info('Dashboard', 'Stopped')


def _get_local_ip():
    """Get the machine's LAN IP address."""
    try:
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return '127.0.0.1'
