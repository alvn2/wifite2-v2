#!/usr/bin/env python
# -*- coding: utf-8 -*-

from .dependency import Dependency
from ..config import Configuration
from ..util.process import Process
from ..util.color import Color
from ..util.logger import log_debug, log_info, log_warning, log_error
import os

hccapx_autoremove = False  # change this to True if you want the hccapx files to be automatically removed

# ─── Hashcat rule files (tried in order during rule-based cracking) ──────────
# These ship with hashcat at /usr/share/hashcat/rules/ on Kali/Parrot/Ubuntu.
# The tool gracefully skips any rule file that doesn't exist on disk.
HASHCAT_RULE_FILES = [
    '/usr/share/hashcat/rules/best64.rule',          # ~64 best transformations (fastest)
    '/usr/share/hashcat/rules/rockyou-30000.rule',   # 30 000 rules derived from rockyou
    '/usr/share/hashcat/rules/d3ad0ne.rule',         # Classic combination rules
    '/usr/share/hashcat/rules/dive.rule',            # Deep password mutation
    '/usr/share/hashcat/rules/toggles5.rule',        # Case toggling
    '/usr/share/hashcat/rules/leetspeak.rule',       # a→4, e→3, o→0, etc.
    # Also check local project wordlists directory
    os.path.join(os.path.dirname(__file__), '../../rules/best64.rule'),
    os.path.join(os.path.dirname(__file__), '../../rules/custom.rule'),
]

# ─── Common WPA mask patterns ─────────────────────────────────────────────────
# Ordered from fastest to slowest. A GPU can test billions/sec for short masks.
WPA_MASKS = [
    # Pure numeric (fastest — ISP defaults, many cheap routers)
    ('8-digit numeric',         '?d?d?d?d?d?d?d?d'),
    ('10-digit numeric',        '?d?d?d?d?d?d?d?d?d?d'),
    ('12-digit numeric',        '?d?d?d?d?d?d?d?d?d?d?d?d'),
    ('9-digit numeric',         '?d?d?d?d?d?d?d?d?d'),
    # Alphanumeric patterns (common ISP-generated passwords)
    ('8-char lower+digit',      '?l?l?l?l?l?l?l?d'),
    ('8-char lower',            '?l?l?l?l?l?l?l?l'),
    ('8-char upper+lower+digit','?u?l?l?l?l?l?l?d'),
    ('9-char lower+digit',      '?l?l?l?l?l?l?l?l?d'),
    ('10-char lower',           '?l?l?l?l?l?l?l?l?l?l'),
    # Mixed case patterns (user-set passwords)
    ('8-char any',              '?a?a?a?a?a?a?a?a'),
    ('9-char any',              '?a?a?a?a?a?a?a?a?a'),
    # Common prefix+number patterns
    ('4-lower+4-digit',         '?l?l?l?l?d?d?d?d'),
    ('5-lower+3-digit',         '?l?l?l?l?l?d?d?d'),
    ('upper+7-lower',           '?u?l?l?l?l?l?l?l'),
    ('upper+6-lower+digit',     '?u?l?l?l?l?l?l?d'),
    ('upper+5-lower+2-digit',   '?u?l?l?l?l?l?d?d'),
]


class Hashcat(Dependency):
    dependency_required = False
    dependency_name = 'hashcat'
    dependency_url = 'https://hashcat.net/hashcat/'

    @staticmethod
    def should_use_force():
        """Returns True if --force flag is needed (no hardware GPU or broken driver)."""
        command = ['hashcat', '-I']
        try:
            stderr = Process(command).stderr()
            # BUG FIX: original code was: 'string' or <bool> which always returns
            # the string (truthy), so --force was always added. Fixed below:
            return ('No devices found/left' in stderr or
                    'Unstable OpenCL driver detected!' in stderr)
        except Exception:
            return False

    @staticmethod
    def _parse_hashcat_key(stdout):
        """Extract cracked password from hashcat output. Returns key string or None."""
        if ':' not in stdout:
            return None
        for line in stdout.strip().split('\n'):
            if ':' not in line:
                continue
            if line.startswith('The plugin') or 'hashcat.net' in line:
                continue
            parts = line.split(':')
            if len(parts) >= 2:
                key = parts[-1].strip()
                if key and 8 <= len(key) <= 63:  # Valid WPA password length
                    return key
        return None

    @staticmethod
    def _build_base_command(hashcat_mode, hash_file, attack_mode='0', extra_args=None):
        """Build base hashcat command with GPU workload profile."""
        use_force = Hashcat.should_use_force()
        cmd = [
            'hashcat',
            '--quiet',
            '-m', hashcat_mode,
            '-a', attack_mode,
            '-w', '4',                             # Max workload profile (uses full GPU)
            '--optimized-kernel-execute-length',   # Kernel optimization for speed
            hash_file,
        ]
        if use_force:
            cmd.append('--force')
        if extra_args:
            cmd.extend(extra_args)
        return cmd

    @staticmethod
    def _run_hashcat_and_parse(command, show_command=False):
        """
        Run a hashcat command, then run with --show if it returns nothing.
        Returns cracked key string or None.
        """
        for extra in ([], ['--show']):
            cmd = command + extra
            if show_command:
                Color.pl('{+} {D}Running: {W}{P}%s{W}' % ' '.join(cmd))
            process = Process(cmd)
            stdout, stderr = process.get_output()
            if 'No hashes loaded' in stdout or 'No hashes loaded' in stderr:
                return None  # Invalid hash file — no point retrying
            key = Hashcat._parse_hashcat_key(stdout)
            if key:
                return key
        return None

    @staticmethod
    def crack_handshake(handshake_obj, target_is_wpa3_sae, show_command=False):
        """
        Cracks a WPA/WPA2/WPA3 handshake using a multi-stage pipeline:
          Stage 1 — Plain wordlist (fast, catches obvious passwords)
          Stage 2 — Rule-based mutations (best64, rockyou-30000, dive, etc.)
          Stage 3 — Mask attack (numeric/alphanumeric patterns)
          Stage 4 — aircrack-ng fallback if hash file generation failed
        """
        hash_file = HcxPcapngTool.generate_hash_file(
            handshake_obj, target_is_wpa3_sae, show_command=show_command
        )

        # If hash file generation failed, fall back to aircrack-ng
        if hash_file is None:
            Color.pl('{!} {O}Hash generation failed — falling back to aircrack-ng{W}')
            from .aircrack import Aircrack
            return Aircrack.crack_handshake(handshake_obj, show_command=show_command)

        hashcat_mode = '22000'
        file_type_msg = 'WPA3-SAE' if target_is_wpa3_sae else 'WPA/WPA2'

        key = None
        try:
            # ── Stage 1: Plain wordlist ─────────────────────────────────────
            if Configuration.wordlist and os.path.exists(Configuration.wordlist):
                Color.pl(f'{{+}} {{C}}[Stage 1/3] Wordlist attack on {file_type_msg} hash...{{W}}')
                cmd = Hashcat._build_base_command(hashcat_mode, hash_file,
                                                  extra_args=[Configuration.wordlist])
                key = Hashcat._run_hashcat_and_parse(cmd, show_command)
                if key:
                    return key
                Color.pl('{!} {O}Wordlist exhausted — moving to rule-based attack{W}')

                # ── Stage 2: Rule-based mutations ───────────────────────────
                Color.pl('{+} {C}[Stage 2/3] Rule-based attack (mutations)...{W}')
                for rule_file in HASHCAT_RULE_FILES:
                    rule_path = os.path.normpath(rule_file)
                    if not os.path.exists(rule_path):
                        continue
                    rule_name = os.path.basename(rule_path)
                    Color.pl(f'{{+}} {{C}}  Applying rules: {{G}}{rule_name}{{W}}')
                    cmd = Hashcat._build_base_command(
                        hashcat_mode, hash_file,
                        extra_args=['-r', rule_path, Configuration.wordlist]
                    )
                    key = Hashcat._run_hashcat_and_parse(cmd, show_command)
                    if key:
                        Color.pl(f'{{+}} {{G}}Password found via rules ({rule_name})!{{W}}')
                        return key

                if not any(os.path.exists(os.path.normpath(r)) for r in HASHCAT_RULE_FILES):
                    Color.pl('{!} {O}No hashcat rule files found — install hashcat rules package{W}')
                    Color.pl('{!} {O}  Try: sudo apt install hashcat{W}')

            else:
                Color.pl('{!} {O}No wordlist set — skipping Stage 1 & 2{W}')
                Color.pl('{!} {O}  Use --dict /path/to/wordlist.txt{W}')

            # ── Stage 3: Mask attack (brute-force smart patterns) ───────────
            Color.pl('{+} {C}[Stage 3/3] Mask attack (common WPA patterns)...{W}')
            for mask_name, mask in WPA_MASKS:
                Color.pl(f'{{+}} {{C}}  Trying mask: {{G}}{mask_name}{{W}} ({mask})')
                cmd = Hashcat._build_base_command(
                    hashcat_mode, hash_file, attack_mode='3',
                    extra_args=[mask]
                )
                key = Hashcat._run_hashcat_and_parse(cmd, show_command)
                if key:
                    Color.pl(f'{{+}} {{G}}Password found via mask ({mask_name})!{{W}}')
                    return key

            return None

        finally:
            # Always clean up the temporary hash file
            if hash_file and os.path.exists(hash_file):
                try:
                    os.remove(hash_file)
                except OSError as e:
                    if Configuration.verbose > 0:
                        Color.pl('{!} {O}Warning: Could not remove hash file: %s{W}' % str(e))

    @staticmethod
    def crack_pmkid(pmkid_file, verbose=False):
        """
        Cracks a PMKID hash file using a multi-stage pipeline:
          Stage 1 — Plain wordlist
          Stage 2 — Rule-based mutations (best64, rockyou-30000, dive, etc.)
          Stage 3 — Mask attack (numeric/alphanumeric patterns)
        Returns:
            Key (str) if found; None if not found.
        """
        show_command = verbose
        hashcat_mode = '22000'

        # ── Stage 1: Plain wordlist ─────────────────────────────────────────
        if Configuration.wordlist and os.path.exists(Configuration.wordlist):
            Color.pl('{+} {C}[PMKID Stage 1/3] Wordlist attack...{W}')
            cmd = Hashcat._build_base_command(
                hashcat_mode, pmkid_file,
                extra_args=[Configuration.wordlist]
            )
            key = Hashcat._run_hashcat_and_parse(cmd, show_command)
            if key:
                return key

            # ── Stage 2: Rule-based mutations ──────────────────────────────
            Color.pl('{+} {C}[PMKID Stage 2/3] Rule-based attack...{W}')
            for rule_file in HASHCAT_RULE_FILES:
                rule_path = os.path.normpath(rule_file)
                if not os.path.exists(rule_path):
                    continue
                rule_name = os.path.basename(rule_path)
                Color.pl(f'{{+}} {{C}}  Rule: {{G}}{rule_name}{{W}}')
                cmd = Hashcat._build_base_command(
                    hashcat_mode, pmkid_file,
                    extra_args=['-r', rule_path, Configuration.wordlist]
                )
                key = Hashcat._run_hashcat_and_parse(cmd, show_command)
                if key:
                    Color.pl(f'{{+}} {{G}}PMKID cracked via rules ({rule_name})!{{W}}')
                    return key
        else:
            Color.pl('{!} {O}No wordlist — skipping PMKID Stage 1 & 2{W}')

        # ── Stage 3: Mask attack ────────────────────────────────────────────
        Color.pl('{+} {C}[PMKID Stage 3/3] Mask attack...{W}')
        for mask_name, mask in WPA_MASKS:
            Color.pl(f'{{+}} {{C}}  Mask: {{G}}{mask_name}{{W}} ({mask})')
            cmd = Hashcat._build_base_command(
                hashcat_mode, pmkid_file, attack_mode='3',
                extra_args=[mask]
            )
            key = Hashcat._run_hashcat_and_parse(cmd, show_command)
            if key:
                Color.pl(f'{{+}} {{G}}PMKID cracked via mask ({mask_name})!{{W}}')
                return key

        return None


class HcxDumpTool(Dependency):
    dependency_required = False
    dependency_name = 'hcxdumptool'
    dependency_url = 'apt install hcxdumptool'

    def __init__(self, target, pcapng_file):
        if os.path.exists(pcapng_file):
            os.remove(pcapng_file)

        command = [
            'hcxdumptool',
            '-i', Configuration.interface,
            '-c', str(target.channel) + 'a',
            '-w', pcapng_file
        ]

        self.proc = Process(command)

    def poll(self):
        return self.proc.poll()

    def interrupt(self):
        if hasattr(self, 'proc') and self.proc:
            self.proc.interrupt()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.interrupt()


class HcxPcapngTool(Dependency):
    dependency_required = False
    dependency_name = 'hcxpcapngtool'
    dependency_url = 'apt install hcxtools'

    def __init__(self, target):
        self.target = target
        self.bssid = self.target.bssid.lower().replace(':', '')
        self.pmkid_file = Configuration.temp(f'pmkid-{self.bssid}.22000')

    @staticmethod
    def generate_hash_file(handshake_obj, is_wpa3_sae, show_command=False):
        """
        Generates a hash file suitable for Hashcat.
        For WPA/WPA2, generates hash file for mode 22000.
        For WPA3-SAE, generates hash file for mode 22001.
        Both use the same hcxpcapngtool -o flag, as mode 22000 supports both WPA2 and WPA3-SAE.
        """
        import tempfile
        
        hash_type = "WPA3-SAE" if is_wpa3_sae else "WPA/WPA2"
        log_info('HcxPcapngTool', f'Generating {hash_type} hash file from capture: {handshake_obj.capfile}')
        
        # Use mode 22000 format for both WPA2 and WPA3-SAE
        # Hashcat mode 22000 supports WPA-PBKDF2-PMKID+EAPOL (includes SAE)
        # Mode 22001 is for WPA-PMK-PMKID+EAPOL (pre-computed PMK)

        # Create secure temporary file with proper permissions (0600)
        # Using NamedTemporaryFile with delete=False to prevent race conditions
        log_debug('HcxPcapngTool', 'Creating secure temporary hash file')
        with tempfile.NamedTemporaryFile(mode='w', suffix='.22000', delete=False, prefix='wifite_hash_') as tmp:
            hash_file = tmp.name

        # Verify file permissions are secure (0600)
        os.chmod(hash_file, 0o600)
        log_debug('HcxPcapngTool', f'Created temporary hash file: {hash_file} (permissions: 0600)')

        try:
            command = [
                'hcxpcapngtool',
                '-o', hash_file,
                handshake_obj.capfile # Assuming handshake_obj has a capfile attribute
            ]

            log_debug('HcxPcapngTool', f'Running hcxpcapngtool: {" ".join(command)}')
            if show_command:
                Color.pl('{+} {D}Running: {W}{P}%s{W}' % ' '.join(command))

            process = Process(command)
            stdout, stderr = process.get_output()

            log_debug('HcxPcapngTool', f'hcxpcapngtool stdout: {stdout[:200]}...' if len(stdout) > 200 else f'hcxpcapngtool stdout: {stdout}')
            if stderr:
                log_debug('HcxPcapngTool', f'hcxpcapngtool stderr: {stderr[:200]}...' if len(stderr) > 200 else f'hcxpcapngtool stderr: {stderr}')

            if not os.path.exists(hash_file) or os.path.getsize(hash_file) == 0:
                # Check if this is due to missing frames (common with airodump captures)
                if 'no hashes written' in stdout.lower() or 'missing frames' in stdout.lower():
                    log_warning('HcxPcapngTool', 'Hash generation failed: capture quality issue (missing frames)')
                    #Color.pl('{!} {O}Warning: hcxpcapngtool could not extract hash (capture quality issue){W}')
                    #Color.pl('{!} {O}The capture file is missing required frames or metadata{W}')
                    #Color.pl('{!} {O}This is common with airodump-ng captures - consider using hcxdumptool instead{W}')
                    # Cleanup failed hash file
                    if os.path.exists(hash_file):
                        try:
                            os.remove(hash_file)
                            log_debug('HcxPcapngTool', 'Cleaned up empty hash file')
                        except OSError:
                            pass
                    # Return None to signal fallback to aircrack-ng should be used
                    return None

                # For other errors, provide detailed error message
                error_msg = f'Failed to generate {"SAE hash" if is_wpa3_sae else "WPA/WPA2 hash"} file.'
                error_msg += f'\nOutput from hcxpcapngtool:\nSTDOUT: {stdout}\nSTDERR: {stderr}'
                log_error('HcxPcapngTool', f'Hash generation failed: {error_msg}')
                
                # Also include tshark check for WPA3
                if is_wpa3_sae:
                    from .tshark import Tshark
                    tshark_check_cmd = ['tshark', '-r', handshake_obj.capfile, '-Y', 'wlan.fc.type_subtype == 0x0b'] # Authentication frames
                    tshark_process = Process(tshark_check_cmd)
                    tshark_stdout, _ = tshark_process.get_output()
                    if not tshark_stdout:
                        error_msg += '\nAdditionally, tshark found no authentication frames in the capture file. Ensure it is a valid WPA3-SAE handshake.'
                        log_debug('HcxPcapngTool', 'tshark found no authentication frames in capture')
                    else:
                        frame_count = len(tshark_stdout.strip().split(chr(10)))
                        error_msg += f'\nTshark found {frame_count} authentication frames in the capture.'
                        log_debug('HcxPcapngTool', f'tshark found {frame_count} authentication frames')

                raise ValueError(error_msg)
            
            file_size = os.path.getsize(hash_file)
            log_info('HcxPcapngTool', f'Hash file generated successfully: {hash_file} ({file_size} bytes)')
            return hash_file
        except Exception as e:
            # Cleanup hash file on any error
            log_error('HcxPcapngTool', f'Exception during hash generation: {str(e)}', e)
            if hash_file and os.path.exists(hash_file):
                try:
                    os.remove(hash_file)
                    log_debug('HcxPcapngTool', 'Cleaned up temporary hash file after error')
                    if Configuration.verbose > 1:
                        Color.pl('{!} {O}Cleaned up temporary hash file after error{W}')
                except OSError as cleanup_err:
                    log_debug('HcxPcapngTool', f'Failed to cleanup hash file: {str(cleanup_err)}')
                    pass
            raise

    @staticmethod
    def generate_john_file(handshake, show_command=False):
        import tempfile
        
        log_info('HcxPcapngTool', f'Generating John the Ripper file from capture: {handshake.capfile}')
        
        # Create secure temporary file with proper permissions (0600)
        # Using NamedTemporaryFile with delete=False to prevent race conditions
        log_debug('HcxPcapngTool', 'Creating secure temporary john file')
        with tempfile.NamedTemporaryFile(mode='w', suffix='.john', delete=False, prefix='wifite_john_') as tmp:
            john_file = tmp.name
        
        # Verify file permissions are secure (0600)
        os.chmod(john_file, 0o600)
        log_debug('HcxPcapngTool', f'Created temporary john file: {john_file} (permissions: 0600)')

        try:
            command = [
                'hcxpcapngtool',
                '--john', john_file,
                handshake.capfile
            ]

            log_debug('HcxPcapngTool', f'Running hcxpcapngtool: {" ".join(command)}')
            if show_command:
                Color.pl('{+} {D}Running: {W}{P}%s{W}' % ' '.join(command))

            process = Process(command)
            stdout, stderr = process.get_output()
            
            log_debug('HcxPcapngTool', f'hcxpcapngtool stdout: {stdout[:200]}...' if len(stdout) > 200 else f'hcxpcapngtool stdout: {stdout}')
            if stderr:
                log_debug('HcxPcapngTool', f'hcxpcapngtool stderr: {stderr[:200]}...' if len(stderr) > 200 else f'hcxpcapngtool stderr: {stderr}')
            
            if not os.path.exists(john_file):
                error_msg = 'Failed to generate .john file, output: \n%s\n%s' % (stdout, stderr)
                log_error('HcxPcapngTool', error_msg)
                raise ValueError(error_msg)

            file_size = os.path.getsize(john_file)
            log_info('HcxPcapngTool', f'John file generated successfully: {john_file} ({file_size} bytes)')
            return john_file
        except Exception as e:
            # Cleanup john file on any error
            log_error('HcxPcapngTool', f'Exception during john file generation: {str(e)}', e)
            if john_file and os.path.exists(john_file):
                try:
                    os.remove(john_file)
                    log_debug('HcxPcapngTool', 'Cleaned up temporary john file after error')
                    if Configuration.verbose > 1:
                        Color.pl('{!} {O}Cleaned up temporary john file after error{W}')
                except OSError as cleanup_err:
                    log_debug('HcxPcapngTool', f'Failed to cleanup john file: {str(cleanup_err)}')
                    pass
            raise

    def get_pmkid_hash(self, pcapng_file):
        if os.path.exists(self.pmkid_file):
            os.remove(self.pmkid_file)

        command = 'hcxpcapngtool -o ' + self.pmkid_file + " " + pcapng_file
        hcxpcap_proc = Process(command)
        hcxpcap_proc.wait()

        if not os.path.exists(self.pmkid_file):
            return None

        with open(self.pmkid_file, 'r') as f:
            output = f.read()
            # Each line looks like:
            # hash*bssid*station*essid

        # Note: The dumptool will record *anything* it finds, ignoring the filterlist.
        # Check that we got the right target (filter by BSSID)
        matching_pmkid_hash = None
        for line in output.split('\n'):
            fields = line.split('*')
            if len(fields) >= 3 and fields[3].lower() == self.bssid:
                # Found it
                matching_pmkid_hash = line
                break

        os.remove(self.pmkid_file)
        return matching_pmkid_hash

    @staticmethod
    def extract_all_pmkids(pcapng_file):
        """
        Extract all PMKID hashes from a pcapng file.

        Args:
            pcapng_file: Path to pcapng capture file

        Returns:
            List of dicts: [{'bssid': str, 'essid': str, 'hash': str}, ...]
        """
        import tempfile
        
        log_info('HcxPcapngTool', f'Extracting all PMKIDs from capture: {pcapng_file}')
        
        # Create secure temporary file with proper permissions (0600)
        # Using NamedTemporaryFile with delete=False to prevent race conditions
        log_debug('HcxPcapngTool', 'Creating secure temporary PMKID hash file')
        with tempfile.NamedTemporaryFile(mode='w', suffix='.22000', delete=False, prefix='wifite_pmkids_') as tmp:
            temp_hash_file = tmp.name
        
        # Verify file permissions are secure (0600)
        os.chmod(temp_hash_file, 0o600)
        log_debug('HcxPcapngTool', f'Created temporary PMKID hash file: {temp_hash_file} (permissions: 0600)')

        # Check if pcapng file exists
        if not os.path.exists(pcapng_file):
            log_warning('HcxPcapngTool', f'PMKID extraction failed: capture file not found: {pcapng_file}')
            return []

        command = [
            'hcxpcapngtool',
            '-o', temp_hash_file,
            pcapng_file
        ]

        log_debug('HcxPcapngTool', f'Running hcxpcapngtool: {" ".join(command)}')
        process = Process(command)
        process.wait()

        # If extraction failed or no hashes found, return empty list
        if not os.path.exists(temp_hash_file):
            log_warning('HcxPcapngTool', 'PMKID extraction failed: no hash file generated')
            return []

        pmkids = []
        try:
            with open(temp_hash_file, 'r') as f:
                for line in f:
                    line = line.strip()

                    # Skip empty lines
                    if not line:
                        continue

                    # PMKID hash format: WPA*01*PMKID*MAC_AP*MAC_CLIENT*ESSID
                    # or: WPA*02*PMKID*MAC_AP*MAC_CLIENT*ESSID (for WPA2)
                    # The hash line should start with 'WPA*'
                    if not line.startswith('WPA*'):
                        continue

                    # Parse hash fields
                    fields = line.split('*')

                    # Need at least 6 fields for a valid PMKID hash
                    if len(fields) < 6:
                        continue

                    # Extract BSSID (MAC_AP), ESSID, and full hash
                    # fields[0] = 'WPA'
                    # fields[1] = type (01 or 02)
                    # fields[2] = PMKID hash
                    # fields[3] = MAC_AP (BSSID)
                    # fields[4] = MAC_CLIENT
                    # fields[5] = ESSID (may be empty or hex-encoded)

                    bssid = fields[3] if len(fields) > 3 else ''
                    essid_hex = fields[5] if len(fields) > 5 else ''

                    # Format BSSID with colons (convert from 'aabbccddeeff' to 'aa:bb:cc:dd:ee:ff')
                    if bssid and len(bssid) == 12:
                        bssid = ':'.join([bssid[i:i+2] for i in range(0, 12, 2)]).upper()

                    # Decode ESSID from hex to ASCII
                    essid = ''
                    if essid_hex:
                        try:
                            # ESSID is hex-encoded, decode it to get the actual network name
                            essid = bytes.fromhex(essid_hex).decode('utf-8', errors='ignore')
                        except (ValueError, UnicodeDecodeError):
                            # If decoding fails, use the hex value as-is
                            essid = essid_hex

                    pmkids.append({
                        'bssid': bssid,
                        'essid': essid,
                        'hash': line
                    })
                    log_debug('HcxPcapngTool', f'Extracted PMKID for {essid} ({bssid})')
            
            log_info('HcxPcapngTool', f'Successfully extracted {len(pmkids)} PMKID(s) from capture')
        except Exception as e:
            # Handle any file reading errors gracefully
            log_error('HcxPcapngTool', f'Error parsing PMKID hashes: {str(e)}', e)
            Color.pl('{!} {R}Error parsing PMKID hashes: {O}%s{W}' % str(e))
        finally:
            # Clean up temporary file
            if os.path.exists(temp_hash_file):
                try:
                    os.remove(temp_hash_file)
                    log_debug('HcxPcapngTool', 'Cleaned up temporary PMKID hash file')
                    if Configuration.verbose > 1:
                        Color.pl('{!} {O}Cleaned up temporary PMKID hash file{W}')
                except OSError as e:
                    log_warning('HcxPcapngTool', f'Failed to cleanup PMKID hash file: {str(e)}')
                    if Configuration.verbose > 0:
                        Color.pl('{!} {O}Warning: Could not remove PMKID hash file: %s{W}' % str(e))

        return pmkids
