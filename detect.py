#!/usr/bin/env python3
"""
Python Log Anomaly Detector
Analyzes Apache access logs to detect suspicious patterns and anomalies.

Improvements:
 - Robust parsing of Apache combined log format
 - Timestamp parsed to datetime for real rate-window detection
 - Sliding-window rate-limit check (N requests within WINDOW_SECONDS)
 - Safe success-rate calculation (avoid div by zero)
 - CLI arguments for thresholds and input/output files
"""

import re
import argparse
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, List

# Default configuration thresholds (can be overridden from CLI)
FAILED_LOGIN_THRESHOLD = 3   # Flag IPs with >= this failed login attempts
HIGH_REQUEST_THRESHOLD = 50  # Flag IPs with >= this total requests
RATE_LIMIT_THRESHOLD = 20    # Flag IPs with >= this many requests within RATE_WINDOW_SECONDS
RATE_WINDOW_SECONDS = 60     # Time window (seconds) to consider for rate limiting
MULTI_AGENT_THRESHOLD = 3    # > this many unique user agents flags suspicious activity

# Regex for Combined Log Format (common + referer + user-agent).
# Example: 127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET /path HTTP/1.1" 200 2326 "http://..." "UA"
LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) '                 # IP
    r'\S+ \S+ '                     # ident and authuser (usually '- -')
    r'\[(?P<timestamp>.*?)\] '      # [timestamp]
    r'"(?P<request>.*?)" '          # "METHOD path HTTP/..."
    r'(?P<status>\d{3}) '           # status code
    r'(?P<size>\d+|-) '             # size or -
    r'"(?P<referer>.*?)" '          # "referer" (may be -)
    r'"(?P<user_agent>.*?)"'        # "user-agent" (may be -)
)

APACHE_TIME_FORMATS = [
    "%d/%b/%Y:%H:%M:%S %z",  # standard: 10/Oct/2000:13:55:36 -0700
    "%d/%b/%Y:%H:%M:%S"      # fallback without timezone
]


def parse_apache_time(ts: str) -> Optional[datetime]:
    """Try to parse Apache timestamp into a timezone-aware datetime if possible."""
    for fmt in APACHE_TIME_FORMATS:
        try:
            # If format lacks timezone, treat as naive datetime
            dt = datetime.strptime(ts, fmt)
            # If parsed without tzinfo, return naive datetime (still useful)
            return dt
        except Exception:
            continue
    return None


class LogAnalyzer:
    """Analyzes Apache access logs for security anomalies"""
    def __init__(
        self,
        log_file: str,
        failed_login_threshold: int = FAILED_LOGIN_THRESHOLD,
        high_request_threshold: int = HIGH_REQUEST_THRESHOLD,
        rate_limit_threshold: int = RATE_LIMIT_THRESHOLD,
        rate_window_seconds: int = RATE_WINDOW_SECONDS,
        multi_agent_threshold: int = MULTI_AGENT_THRESHOLD
    ):
        self.log_file = log_file
        self.failed_login_threshold = failed_login_threshold
        self.high_request_threshold = high_request_threshold
        self.rate_limit_threshold = rate_limit_threshold
        self.rate_window_seconds = rate_window_seconds
        self.multi_agent_threshold = multi_agent_threshold

        self.ip_requests = defaultdict(int)
        self.ip_failed_logins = defaultdict(int)
        # For rate-window check, keep a deque of datetimes for each IP (efficient pops from left)
        self.ip_timestamps = defaultdict(lambda: deque())
        self.ip_user_agents = defaultdict(set)

        self.total_requests = 0
        self.failed_requests = 0

    def parse_log_line(self, line: str) -> Optional[Dict[str, Any]]:
        """Parse an Apache combined log line. Returns dict or None on failure."""
        m = LOG_PATTERN.match(line)
        if not m:
            return None

        ip = m.group("ip")
        ts_str = m.group("timestamp")
        req = m.group("request")
        status = m.group("status")
        size = m.group("size")
        referer = m.group("referer") or "-"
        user_agent = m.group("user_agent") or "-"

        # Parse timestamp into datetime if possible
        ts_dt = parse_apache_time(ts_str)

        return {
            "ip": ip,
            "timestamp": ts_dt,   # may be None if parsing failed
            "timestamp_raw": ts_str,
            "request": req,
            "status": status,
            "size": size,
            "referer": referer,
            "user_agent": user_agent
        }

    def is_failed_login(self, parsed: Dict[str, Any]) -> bool:
        """
        Determine if a request represents a failed login attempt.
        - 401/403 considered failed auth.
        - Login-related URLs with 4xx/5xx treated as failed.
        """
        status = parsed.get("status", "")
        request = (parsed.get("request") or "").lower()
        if status in ("401", "403"):
            return True
        # If request contains login/signin/auth keywords and returned an error-ish code
        if any(k in request for k in ("login", "signin", "auth")):
            if status.startswith("4") or status.startswith("5"):
                return True
        return False

    def analyze_logs(self) -> bool:
        """Read the log file and collect statistics. Returns True on success."""
        print(f"[*] Starting analysis of {self.log_file}...")
        try:
            with open(self.log_file, "r", encoding="utf-8", errors="replace") as fh:
                for line_num, raw_line in enumerate(fh, 1):
                    line = raw_line.strip()
                    if not line:
                        continue

                    parsed = self.parse_log_line(line)
                    if not parsed:
                        print(f"[!] Warning: Could not parse line {line_num}: {line[:120]}")
                        continue

                    ip = parsed["ip"]
                    self.total_requests += 1
                    self.ip_requests[ip] += 1

                    # user agent
                    self.ip_user_agents[ip].add(parsed.get("user_agent", "-"))

                    # failed login
                    if self.is_failed_login(parsed):
                        self.ip_failed_logins[ip] += 1
                        self.failed_requests += 1

                    # timestamps: only append if we parsed timestamp (else fallback to counting only)
                    ts = parsed.get("timestamp")
                    if ts:
                        dq: deque = self.ip_timestamps[ip]
                        dq.append(ts)
                        # Optional: keep deque trimmed to only recent window + a buffer to save memory
                        # We'll not aggressively trim here; trimming happens in rate-check
                    else:
                        # If timestamp parsing failed, still append a marker (None) to keep counts consistent
                        # but don't include in deque operations later
                        self.ip_timestamps[ip].append(None)

            print(f"[+] Analysis complete: {self.total_requests} requests processed")
            return True

        except FileNotFoundError:
            print(f"[!] Error: Log file '{self.log_file}' not found!")
            return False
        except Exception as e:
            print(f"[!] Error during analysis: {e}")
            return False

    def identify_suspicious_ips(self) -> Dict[str, List]:
        """
        Identify suspicious IPs based on thresholds.
        Rate-limit detection uses sliding window: RATE_WINDOW_SECONDS and RATE_LIMIT_THRESHOLD.
        """
        suspicious = {
            "failed_logins": [],
            "high_volume": [],
            "rate_limit": [],
            "multiple_agents": []
        }

        # Failed logins
        for ip, count in self.ip_failed_logins.items():
            if count >= self.failed_login_threshold:
                suspicious["failed_logins"].append((ip, count))

        # High volume
        for ip, count in self.ip_requests.items():
            if count >= self.high_request_threshold:
                suspicious["high_volume"].append((ip, count))

        # Multiple user agents
        for ip, agents in self.ip_user_agents.items():
            if len(agents) > self.multi_agent_threshold:
                suspicious["multiple_agents"].append((ip, len(agents)))

        # Rate-limit / rapid requests (sliding window)
        window = timedelta(seconds=self.rate_window_seconds)
        for ip, dq in self.ip_timestamps.items():
            # Filter out None timestamps (unparsed). We'll derive a count fallback if many timestamps are unparsed.
            # Keep only datetime objects
            times: List[datetime] = [t for t in dq if isinstance(t, datetime)]
            if not times:
                # If none are parseable, use total request count as fallback (less precise)
                if len(dq) >= self.rate_limit_threshold:
                    suspicious["rate_limit"].append((ip, len(dq)))
                continue

            # Sliding window check: find maximum number of entries in any window of length `window`.
            # Since times may be unsorted (but appended in file order), sort them.
            times.sort()
            left = 0
            max_in_window = 0
            for right in range(len(times)):
                # shift left while window too large
                while times[right] - times[left] > window:
                    left += 1
                current_count = right - left + 1
                if current_count > max_in_window:
                    max_in_window = current_count

            if max_in_window >= self.rate_limit_threshold:
                suspicious["rate_limit"].append((ip, max_in_window))

        # Sort lists by severity (highest counts first)
        suspicious["failed_logins"].sort(key=lambda x: x[1], reverse=True)
        suspicious["high_volume"].sort(key=lambda x: x[1], reverse=True)
        suspicious["rate_limit"].sort(key=lambda x: x[1], reverse=True)
        suspicious["multiple_agents"].sort(key=lambda x: x[1], reverse=True)

        return suspicious

    def generate_report(self, output_file: str = "report.txt") -> None:
        """Generate a text report summarizing findings with the exact requested format."""
        suspicious = self.identify_suspicious_ips()
        print(f"[*] Generating report: {output_file}")

        try:
            with open(output_file, "w", encoding="utf-8") as fh:
                # Header
                sep = "=" * 70
                fh.write(sep + "\n")
                fh.write("        APACHE LOG ANOMALY DETECTION REPORT\n")
                fh.write(sep + "\n")
                fh.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                fh.write(f"Log File: {self.log_file}\n")
                fh.write(sep + "\n\n")

                # Summary statistics
                fh.write("SUMMARY STATISTICS\n")
                fh.write("-" * 70 + "\n")
                fh.write(f"Total Requests Analyzed: {self.total_requests}\n")
                fh.write(f"Unique IP Addresses: {len(self.ip_requests)}\n")
                fh.write(f"Failed Requests: {self.failed_requests}\n")
                if self.total_requests > 0:
                    success_rate = (self.total_requests - self.failed_requests) / self.total_requests * 100
                    fh.write(f"Success Rate: {success_rate:.2f}%\n\n")
                else:
                    fh.write("Success Rate: N/A\n\n")

                # Failed login attempts
                fh.write("SUSPICIOUS ACTIVITY: FAILED LOGIN ATTEMPTS\n")
                fh.write("-" * 70 + "\n")
                fh.write(f"Threshold: {self.failed_login_threshold} or more failed attempts\n\n")
                if suspicious["failed_logins"]:
                    fh.write(f"{'IP Address':<20} {'Failed Attempts':<20} {'Threat Level'}\n")
                    fh.write("-" * 70 + "\n")
                    for ip, count in suspicious["failed_logins"]:
                        threat = "CRITICAL" if count >= 10 else "HIGH" if count >= 5 else "MEDIUM"
                        fh.write(f"{ip:<20} {count:<20} {threat}\n")
                    fh.write("\n")
                else:
                    fh.write("No suspicious failed login patterns detected.\n\n")

                # High request volume
                fh.write("SUSPICIOUS ACTIVITY: HIGH REQUEST VOLUME\n")
                fh.write("-" * 70 + "\n")
                fh.write(f"Threshold: {self.high_request_threshold} or more total requests\n\n")
                if suspicious["high_volume"]:
                    fh.write(f"{'IP Address':<20} {'Total Requests':<20} {'Threat Level'}\n")
                    fh.write("-" * 70 + "\n")
                    for ip, count in suspicious["high_volume"]:
                        threat = "CRITICAL" if count >= 100 else "HIGH" if count >= 75 else "MEDIUM"
                        fh.write(f"{ip:<20} {count:<20} {threat}\n")
                    fh.write("\n")
                else:
                    fh.write("No abnormal request volume detected.\n\n")

                # Rapid requests / rate-limit
                fh.write("SUSPICIOUS ACTIVITY: RAPID REQUEST PATTERNS\n")
                fh.write("-" * 70 + "\n")
                fh.write(f"IPs making {self.rate_limit_threshold}+ requests (potential DDoS/scanning)\n\n")
                if suspicious["rate_limit"]:
                    fh.write(f"{'IP Address':<20} {'Request Count':<20} {'Assessment'}\n")
                    fh.write("-" * 70 + "\n")
                    for ip, count in suspicious["rate_limit"]:
                        assessment = "Bot/Scanner" if count >= 50 else "Suspicious"
                        fh.write(f"{ip:<20} {count:<20} {assessment}\n")
                    fh.write("\n")
                else:
                    fh.write("No rapid request patterns detected.\n\n")

                # Multiple user agents
                fh.write("SUSPICIOUS ACTIVITY: MULTIPLE USER AGENTS\n")
                fh.write("-" * 70 + "\n")
                fh.write("IPs using multiple user agents (potential bot activity)\n\n")
                if suspicious["multiple_agents"]:
                    fh.write(f"{'IP Address':<20} {'Unique Agents':<20} {'Assessment'}\n")
                    fh.write("-" * 70 + "\n")
                    for ip, count in suspicious["multiple_agents"]:
                        fh.write(f"{ip:<20} {count:<20} {'Likely Bot'}\n")
                    fh.write("\n")
                else:
                    fh.write("No suspicious user agent patterns detected.\n\n")

                # Top 10 Most Active IPs (fixed width like sample)
                fh.write("TOP 10 MOST ACTIVE IP ADDRESSES\n")
                fh.write("-" * 70 + "\n")
                fh.write(f"{'Rank':<8} {'IP Address':<20} {'Request Count':<20}\n")
                fh.write("-" * 70 + "\n")
                top_ips = sorted(self.ip_requests.items(), key=lambda x: x[1], reverse=True)[:10]
                for rank, (ip, count) in enumerate(top_ips, 1):
                    fh.write(f"{rank:<8} {ip:<20} {count:<20}\n")
                fh.write("\n")

                # Security recommendations
                fh.write("SECURITY RECOMMENDATIONS\n")
                fh.write("-" * 70 + "\n")
                total_suspicious = sum(len(v) for v in suspicious.values())
                if total_suspicious == 0:
                    fh.write("✓ No immediate security threats detected.\n")
                    fh.write("✓ Continue monitoring for unusual patterns.\n")
                else:
                    fh.write(f"⚠ {total_suspicious} suspicious IP(s) detected\n\n")
                    if suspicious["failed_logins"]:
                        fh.write("• IMMEDIATE: Block or rate-limit IPs with repeated failed logins\n")
                        fh.write("  - Implement account lockout policies\n")
                        fh.write("  - Consider CAPTCHA for login pages\n\n")
                    # Only include bot detection section if relevant per sample
                    if suspicious["rate_limit"] or suspicious["multiple_agents"]:
                        fh.write("• Deploy bot detection mechanisms\n")
                        fh.write("  - Use Web Application Firewall (WAF)\n")
                        fh.write("  - Implement behavioral analysis\n\n")

                # Conclusion
                fh.write("\n" + sep + "\n")
                fh.write("CONCLUSION\n")
                fh.write(sep + "\n")
                if total_suspicious == 0:
                    fh.write("The analyzed log file shows normal traffic patterns with no\n")
                    fh.write("significant security concerns. Continue regular monitoring.\n")
                elif total_suspicious <= 3:
                    fh.write("Moderate security concerns detected. Review the flagged IPs and\n")
                    fh.write("implement recommended security measures. Monitor for continued\n")
                    fh.write("suspicious activity.\n")
                else:
                    fh.write("ALERT: Multiple security threats detected! Immediate action required.\n")
                    fh.write("Review all flagged IPs, implement blocking rules, and consider\n")
                    fh.write("enhanced security measures such as WAF deployment.\n")

                fh.write("\n" + sep + "\n")
                fh.write("End of Report\n")
                fh.write(sep + "\n")

            print(f"[+] Report successfully generated: {output_file}")

        except Exception as e:
            print(f"[!] Failed to write report: {e}")


def cli_main():
    parser = argparse.ArgumentParser(description="Apache Log Anomaly Detector")
    parser.add_argument("logfile", help="Path to Apache combined log file")
    parser.add_argument("--out", default="report.txt", help="Report output filename")
    parser.add_argument("--failed", type=int, default=FAILED_LOGIN_THRESHOLD,
                        help="Failed login threshold (default: 3)")
    parser.add_argument("--high", type=int, default=HIGH_REQUEST_THRESHOLD,
                        help="High request volume threshold (default: 50)")
    parser.add_argument("--rate", type=int, default=RATE_LIMIT_THRESHOLD,
                        help="Number of requests in window to flag rate-limit (default: 20)")
    parser.add_argument("--window", type=int, default=RATE_WINDOW_SECONDS,
                        help="Window in seconds for rate-limit detection (default: 60)")
    parser.add_argument("--multi-agents", type=int, default=MULTI_AGENT_THRESHOLD,
                        help="Unique user agent threshold for 'multiple agents' (default: 3)")

    args = parser.parse_args()

    analyzer = LogAnalyzer(
        args.logfile,
        failed_login_threshold=args.failed,
        high_request_threshold=args.high,
        rate_limit_threshold=args.rate,
        rate_window_seconds=args.window,
        multi_agent_threshold=args.multi_agents
    )

    if analyzer.analyze_logs():
        analyzer.generate_report(args.out)
        print(f"[+] Analysis complete! Check '{args.out}' for details.")
    else:
        print("[!] Analysis failed. See messages above.")

if __name__ == "__main__":
    cli_main()
