#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
cloud_crack.py — Offload handshake cracking to a remote GPU server.

Supported backends (all are plug-in modules):
  - RunPod Serverless API  (GPU in the cloud, pay per second)
  - Custom self-hosted     (POST to your own rig with an API key)
  - Generic HTTP API       (any endpoint that speaks the same JSON contract)

Protocol:
  POST /crack
      Body: { "hash": "<base64-hc22000>", "mode": "22000", "essid": "..." }
  Response: { "status": "cracked|running|failed", "password": "...", "job_id": "..." }

  GET /status/<job_id>
      Response: { "status": "...", "password": "..." }

Usage:
    client = CloudCrackClient.from_config()   # reads Configuration.*
    key = client.crack(hash_file='/tmp/capture.hc22000', essid='HomeWifi')
"""

import os
import time
import base64
import json
import socket
import threading
from ..config import Configuration
from ..util.color import Color
from ..util.logger import log_info, log_debug, log_warning, log_error


# How long to poll for a result before giving up (seconds)
CLOUD_TIMEOUT_DEFAULT = 600   # 10 minutes
POLL_INTERVAL = 5             # Check results every 5 seconds


class CloudCrackClient:
    """
    Client for cloud-based GPU cracking.

    Converts a local hash file to base64, uploads it to the configured
    remote endpoint, and polls until a result arrives or timeout hits.
    """

    def __init__(self, endpoint, api_key=None, timeout=CLOUD_TIMEOUT_DEFAULT):
        """
        Args:
            endpoint: Full URL of the cracking API  (e.g. 'https://your-rig.com/crack')
            api_key:  Optional bearer token
            timeout:  Max seconds to wait for a result
        """
        self.endpoint = endpoint.rstrip('/')
        self.api_key = api_key
        self.timeout = timeout
        self._result_cache = {}   # job_id → result
        self._lock = threading.Lock()

    # ──────────────────────────────────────────────────────────────────────────
    # Public API
    # ──────────────────────────────────────────────────────────────────────────

    @classmethod
    def from_config(cls):
        """Build a client from Configuration.cloud_crack_* settings."""
        endpoint = getattr(Configuration, 'cloud_crack_endpoint', None)
        api_key  = getattr(Configuration, 'cloud_crack_api_key', None)
        timeout  = getattr(Configuration, 'cloud_crack_timeout', CLOUD_TIMEOUT_DEFAULT)

        if not endpoint:
            return None   # Cloud cracking not configured

        log_info('CloudCrack', f'Cloud cracking enabled: {endpoint}')
        return cls(endpoint=endpoint, api_key=api_key, timeout=timeout)

    def is_available(self):
        """Quick connectivity check. Returns True if the endpoint is reachable."""
        try:
            from urllib.request import urlopen, Request
            req = Request(f'{self.endpoint}/health', method='GET')
            if self.api_key:
                req.add_header('Authorization', f'Bearer {self.api_key}')
            resp = urlopen(req, timeout=5)
            return resp.status == 200
        except Exception as e:
            log_debug('CloudCrack', f'Health check failed: {e}')
            return False

    def crack(self, hash_file, essid='', mode='22000'):
        """
        Upload hash file to cloud cracker and wait for result.

        Args:
            hash_file: Path to local .hc22000 / .22000 file
            essid: Target network name (hint for the remote cracker)
            mode: Hashcat mode number (default 22000 = WPA/PMKID)

        Returns:
            Cracked password string, or None if not found / timeout.
        """
        if not os.path.exists(hash_file):
            log_warning('CloudCrack', f'Hash file not found: {hash_file}')
            return None

        log_info('CloudCrack', f'Starting cloud crack for {essid} ({hash_file})')
        Color.pl('{+} {C}Cloud cracking: uploading hash to remote GPU rig...{W}')

        # Read and base64-encode the hash file
        try:
            with open(hash_file, 'rb') as f:
                hash_b64 = base64.b64encode(f.read()).decode('utf-8')
        except (IOError, OSError) as e:
            log_error('CloudCrack', f'Failed to read hash file: {e}')
            return None

        payload = {
            'hash': hash_b64,
            'mode': mode,
            'essid': essid,
            'rules': ['best64', 'rockyou-30000'],   # Server-side rule preference
        }

        # Submit the job
        job_id = self._submit_job(payload)
        if not job_id:
            Color.pl('{!} {O}Cloud crack: failed to submit job{W}')
            return None

        Color.pl('{+} {C}Cloud job submitted: {G}%s{W}' % job_id)

        # Poll for result
        return self._poll_result(job_id)

    def crack_in_background(self, hash_file, essid='', callback=None):
        """
        Submit the cracking job to the cloud in a background thread.

        Args:
            hash_file: Path to .hc22000 file
            essid: Target ESSID
            callback: callable(password) — called when/if cracked

        Returns: threading.Thread (already started)
        """
        def _worker():
            result = self.crack(hash_file, essid)
            if result and callback:
                callback(result)

        t = threading.Thread(target=_worker, name=f'cloud-crack-{essid}')
        t.daemon = True
        t.start()
        Color.pl('{+} {C}Cloud cracking running in background — continuing capture{W}')
        return t

    # ──────────────────────────────────────────────────────────────────────────
    # Internal helpers
    # ──────────────────────────────────────────────────────────────────────────

    def _make_headers(self):
        headers = {'Content-Type': 'application/json'}
        if self.api_key:
            headers['Authorization'] = f'Bearer {self.api_key}'
        return headers

    def _submit_job(self, payload):
        """POST payload to /crack endpoint. Returns job_id or None."""
        try:
            from urllib.request import urlopen, Request
            from urllib.error import URLError

            body = json.dumps(payload).encode('utf-8')
            req = Request(f'{self.endpoint}/crack',
                          data=body, method='POST')
            for k, v in self._make_headers().items():
                req.add_header(k, v)

            resp = urlopen(req, timeout=30)
            data = json.loads(resp.read().decode('utf-8'))
            job_id = data.get('job_id') or data.get('id')
            log_debug('CloudCrack', f'Job submitted: {job_id}')
            return job_id

        except Exception as e:
            log_error('CloudCrack', f'Submit failed: {e}')
            Color.pl('{!} {R}Cloud crack submit error: %s{W}' % str(e))
            return None

    def _poll_result(self, job_id):
        """Poll /status/<job_id> until cracked, failed, or timeout."""
        from urllib.request import urlopen, Request

        deadline = time.time() + self.timeout
        attempt = 0

        while time.time() < deadline:
            attempt += 1
            try:
                req = Request(f'{self.endpoint}/status/{job_id}')
                for k, v in self._make_headers().items():
                    req.add_header(k, v)

                resp = urlopen(req, timeout=10)
                data = json.loads(resp.read().decode('utf-8'))

                status = data.get('status', 'unknown')
                password = data.get('password')

                elapsed = int(time.time() - (deadline - self.timeout))
                Color.pl('\r{+} {C}Cloud crack [{G}%ds{C}] status: {W}%s     ' % (
                    elapsed, status), end='')

                if status == 'cracked' and password:
                    Color.pl('')
                    log_info('CloudCrack', f'Cracked! Password: {password}')
                    Color.pl('{+} {G}Cloud crack SUCCESS: {W}%s' % password)
                    return password

                elif status in ('failed', 'not_found', 'error'):
                    Color.pl('')
                    log_info('CloudCrack', f'Cloud crack finished: {status}')
                    return None

            except Exception as e:
                log_debug('CloudCrack', f'Poll attempt {attempt} error: {e}')

            time.sleep(POLL_INTERVAL)

        Color.pl('')
        log_warning('CloudCrack', f'Timeout after {self.timeout}s, job {job_id}')
        Color.pl('{!} {O}Cloud crack timed out — result may appear later{W}')
        return None


# ─── Configuration additions (patched on top of existing config) ──────────────
# Add these to wifite/config.py defaults to enable cloud cracking:
#
#   cloud_crack_endpoint = None    # e.g. 'https://your-cracker.ngrok.io'  or 'http://192.168.1.100:8000'
#   cloud_crack_api_key  = None    # Bearer token (optional)
#   cloud_crack_timeout  = 600     # Give up after 10 min
#
# CLI flags to add to args.py:
#   --cloud-endpoint  URL of remote cracking API
#   --cloud-key       API authentication key
#   --no-cloud        Disable cloud cracking even if configured
#
# Example server (run on your GPU rig):
# ─────────────────────────────────────
# from fastapi import FastAPI
# import subprocess, base64, uuid, asyncio
#
# app = FastAPI()
# jobs = {}
#
# @app.post('/crack')
# async def submit(payload: dict):
#     job_id = str(uuid.uuid4())
#     hash_b64 = payload['hash']
#     with open(f'/tmp/{job_id}.hc22000', 'wb') as f:
#         f.write(base64.b64decode(hash_b64))
#     asyncio.create_task(run_hashcat(job_id, payload.get('mode', '22000')))
#     jobs[job_id] = {'status': 'running', 'password': None}
#     return {'job_id': job_id}
#
# async def run_hashcat(job_id, mode):
#     proc = await asyncio.create_subprocess_exec(
#         'hashcat', '-m', mode, '-a', '0', '-w', '4',
#         f'/tmp/{job_id}.hc22000', '/wordlists/rockyou.txt',
#         '--potfile-disable', '--quiet',
#         stdout=asyncio.subprocess.PIPE
#     )
#     stdout, _ = await proc.communicate()
#     if stdout and ':' in stdout.decode():
#         password = stdout.decode().strip().split(':')[-1]
#         jobs[job_id] = {'status': 'cracked', 'password': password}
#     else:
#         jobs[job_id] = {'status': 'not_found', 'password': None}
#
# @app.get('/status/{job_id}')
# def status(job_id: str):
#     return jobs.get(job_id, {'status': 'unknown'})
#
# @app.get('/health')
# def health():
#     return {'status': 'ok'}
