#!/usr/bin/env python3
"""
Advanced Security URL Analyzer
A comprehensive tool for analyzing URLs for potential security threats
using multiple security APIs and detection methods.
"""

import requests
import json
import sys
import time
import urllib.parse
import ssl
import socket
import whois
from datetime import datetime
import hashlib
import base64
import re
from urllib.parse import urlparse
import os
import shutil
import subprocess
import gnupg

class SecurityAnalyzer:
    def __init__(self):
        self.banner()
        self.api_keys = {
            'virustotal': '284e2c5fab8583d3a8a93a5a1ff4005b79e7a515eae6accf2e3e08ed8597a60f',
            'safebrowsing': 'AIzaSyAbQXQ3p_uR_3PiGwRDFuENTg9ud8wEwlM'
        }
        self.log_file = "security_analyzer.log"
        self.json_log_file = "security_analyzer.log.json"
        self.gpg = gnupg.GPG()

    def banner(self):
        print(r"""
  ____    _    _____  ______ _____    ______ _____   _________   ___  __  __
 / ___|  / \  | ____||  ____| ____|  |  ___||  ___| |___   ___| / __| | | | |
 \___ \ / _ \ |  _|  | |__  |  _|    |  |_  | |__       | |    | |    | |_| |
  ___) / ___ \| |___ |  __| | |___   |  |_| | |_|_|     | |    | |__  |  _  |
 |____/_/   \_\_____||_|    |_____|  |__|   |_|___|     |_|     \___| |_| |_|
                                                                
   _____        _                 __  __                                          _            
 /  __ \      | |               |  \/  |                                        | |           
 | /  \/ _   _| |__   ___ _ __  | .  . | __ ___   _____   __ _ _ __   __ _  __ _| | _____ _ __ 
 | |    | | | | '_ \ / _ \ '__| | |\/| |/ _` \ \ / / _ \ / _` | '_ \ / _` |/ _` | |/ / _ \ '__|
 | \__/\| |_| | |_) |  __/ |    | |  | | (_| |\ V /  __/| (_| | | | | (_| | (_| |   <  __/ |   
  \____/ \__,_|_.__/ \___|_| ___|_|  |_|\__,_| \_/ \___| \__,_|_| |_|\__, |\__,_|_|\_\___|_|   
            / |                                                       __/ |                    
           _| |                                                     |___/                     
           |_/
                                                        
            SAFE FETCH - Secure URL Analyzer
        """)
        print("="*60)

    def print_result(self, status, message, level="INFO"):
        symbols = {
            "SAFE": "✅",
            "WARNING": "⚠️ ",
            "DANGER": "❌",
            "INFO": "ℹ️ ",
            "CHECKING": "🔍"
        }
        print(f"{symbols.get(level, 'ℹ️ ')} {message}")
        self.log_action(f"{status} - {message}")

    def log_action(self, message):
        with open(self.log_file, 'a') as log:
            log.write(f"{datetime.now()}: {message}\n")

    def save_json_report(self, url, analysis_data):
        data = {
            "timestamp": datetime.now().isoformat(),
            "url": url,
            "results": analysis_data
        }
        with open(self.json_log_file, 'a') as f:
            f.write(json.dumps(data) + "\n")

    def print_section(self, title):
        print(f"\n{'='*20} {title} {'='*20}")

    def perform_signature_analysis(self, file_path):
        self.print_section("SIGNATURE ANALYSIS")
        try:
            with open(file_path, 'rb') as f:
                verified = self.gpg.verify_file(f)
                if verified:
                    self.print_result("SAFE", "PGP signature verified and valid.")
                    return "SAFE"
                else:
                    self.print_result("WARNING", "No valid PGP signature found.", "WARNING")
                    return "WARNING"
        except Exception as e:
            self.print_result("WARNING", f"PGP verification failed: {str(e)}", "WARNING")
            return "UNKNOWN"

    def validate_url(self, url):
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        try:
            result = urlparse(url)
            if not all([result.scheme, result.netloc]):
                return None
            return url
        except:
            return None

    def generate_report(self, url):
        self.print_section("SECURITY REPORT SUMMARY")
        print(f"📋 Analysis completed for: {url}")
        print(f"🕐 Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("\n💡 Recommendations:")
        print("   • Always verify URLs from untrusted sources")
        print("   • Use updated antivirus software")
        print("   • Be cautious with personal information")
        print("   • Check SSL certificates before entering sensitive data")

    # New download_file method
    def download_file(self, url):
     self.print_section("FILE DOWNLOAD")
     headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0 Safari/537.36'
     }
     try:
        local_filename = url.split('/')[-1]
        if not local_filename:
            local_filename = "downloaded_file"
        with requests.get(url, stream=True, headers=headers, timeout=30) as r:
            r.raise_for_status()
            with open(local_filename, 'wb') as f:
                for chunk in r.iter_content(chunk_size=8192):
                    f.write(chunk)
        # Calculate SHA256 hash
        sha256_hash = hashlib.sha256()
        with open(local_filename,"rb") as f:
            for byte_block in iter(lambda: f.read(4096),b""):
                sha256_hash.update(byte_block)
        return local_filename, sha256_hash.hexdigest()
     except Exception as e:
        self.print_result("WARNING", f"File download failed: {str(e)}", "WARNING")
        return None, None

    # Replace check_virustotal with submit + report methods
    def submit_url_virustotal(self, url):
        headers = {'x-apikey': self.api_keys['virustotal']}
        try:
            submit_response = requests.post(
                'https://www.virustotal.com/api/v3/urls',
                headers=headers,
                data={'url': url},
                timeout=10
            )
            if submit_response.status_code in [200, 201]:
                vt_url_id = submit_response.json()['data']['id']
                time.sleep(10)
                return self.get_virustotal_report(vt_url_id)
            else:
                self.print_result("WARNING", f"VirusTotal submit error: {submit_response.status_code}", "WARNING")
        except Exception as e:
            self.print_result("WARNING", f"VirusTotal submit failed: {str(e)}", "WARNING")
        return "UNKNOWN"

    def get_virustotal_report(self, url_id):
        headers = {'x-apikey': self.api_keys['virustotal']}
        try:
            vt_url = f"https://www.virustotal.com/api/v3/analyses/{url_id}"
            response = requests.get(vt_url, headers=headers, timeout=10)
            if response.status_code == 200:
                data = response.json()
                stats = data['data']['attributes']['stats']
                malicious = stats.get('malicious', 0)
                suspicious = stats.get('suspicious', 0)
                total_scans = sum(stats.values())
                if malicious > 0:
                    self.print_result("DANGER", f"VirusTotal: {malicious}/{total_scans} engines detected threats!", "DANGER")
                    return "DANGER"
                elif suspicious > 0:
                    self.print_result("WARNING", f"VirusTotal: {suspicious}/{total_scans} engines flagged as suspicious", "WARNING")
                    return "WARNING"
                else:
                    self.print_result("SAFE", f"VirusTotal: Clean ({total_scans} engines checked)")
                    return "SAFE"
            else:
                self.print_result("WARNING", f"VirusTotal report error: {response.status_code}", "WARNING")
        except Exception as e:
            self.print_result("WARNING", f"VirusTotal report failed: {str(e)}", "WARNING")
        return "UNKNOWN"

    def check_google_safebrowsing(self, url):
        self.print_section("GOOGLE SAFE BROWSING")
        try:
            api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={self.api_keys['safebrowsing']}"
            payload = {
                "client": {"clientId": "security-analyzer", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}]
                }
            }
            response = requests.post(api_url, json=payload, timeout=10)
            if response.status_code == 200:
                data = response.json()
                if 'matches' in data:
                    threat_type = data['matches'][0]['threatType']
                    self.print_result("DANGER", f"Google Safe Browsing: Threat detected - {threat_type}", "DANGER")
                    return "DANGER"
                else:
                    self.print_result("SAFE", "Google Safe Browsing: No threats detected")
                    return "SAFE"
            else:
                self.print_result("WARNING", f"Safe Browsing API error: {response.status_code}", "WARNING")
        except Exception as e:
            self.print_result("WARNING", f"Safe Browsing check failed: {str(e)}", "WARNING")
        return "UNKNOWN"

    def check_redirect_chain(self, url):
        self.print_section("REDIRECT ANALYSIS")
        try:
            response = requests.head(url, allow_redirects=False, timeout=10)
            if response.status_code in [301, 302, 303, 307, 308]:
                redirect_url = response.headers.get('Location')
                if redirect_url:
                    self.print_result("INFO", f"Redirects to: {redirect_url}")
                    if urlparse(url).netloc != urlparse(redirect_url).netloc:
                        self.print_result("WARNING", "Cross-domain redirect detected", "WARNING")
                    else:
                        self.print_result("SAFE", "Same-domain redirect")
                else:
                    self.print_result("WARNING", "Redirect without location header", "WARNING")
            else:
                self.print_result("SAFE", "No redirects detected")
        except Exception as e:
            self.print_result("WARNING", f"Redirect check failed: {str(e)}", "WARNING")

    def check_ssl_certificate(self, domain):
        self.print_section("SSL CERTIFICATE ANALYSIS")
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
            not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
            days_until_expiry = (not_after - datetime.now()).days
            if days_until_expiry > 30:
                self.print_result("SAFE", f"SSL Certificate valid for {days_until_expiry} days")
            elif days_until_expiry > 0:
                self.print_result("WARNING", f"SSL Certificate expires in {days_until_expiry} days", "WARNING")
            else:
                self.print_result("DANGER", "SSL Certificate has expired!", "DANGER")
            issuer = dict(x[0] for x in cert['issuer'])
            self.print_result("INFO", f"Certificate issued by: {issuer.get('organizationName', 'Unknown')}")
        except Exception as e:
            self.print_result("WARNING", f"SSL check failed: {str(e)}", "WARNING")

    def check_domain_info(self, domain):
        self.print_section("DOMAIN INFORMATION")
        try:
            domain_info = whois.whois(domain)
            if domain_info.creation_date:
                creation_date = domain_info.creation_date[0] if isinstance(domain_info.creation_date, list) else domain_info.creation_date
                domain_age = (datetime.now() - creation_date).days
                if domain_age < 30:
                    self.print_result("WARNING", f"Domain is very new ({domain_age} days old)", "WARNING")
                elif domain_age < 365:
                    self.print_result("WARNING", f"Domain is relatively new ({domain_age} days old)", "WARNING")
                else:
                    self.print_result("SAFE", f"Domain age: {domain_age} days")
            if domain_info.registrar:
                self.print_result("INFO", f"Registrar: {domain_info.registrar}")
            if domain_info.country:
                self.print_result("INFO", f"Country: {domain_info.country}")
        except Exception as e:
            self.print_result("WARNING", f"Domain info check failed: {str(e)}", "WARNING")

    def check_suspicious_patterns(self, url):
        self.print_section("PATTERN ANALYSIS")
        suspicious_patterns = [
            (r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}', "IP address instead of domain"),
            (r'[a-zA-Z0-9]{20,}\.', "Suspiciously long subdomain"),
            (r'bit\.ly|tinyurl|t\.co|short', "URL shortening service"),
            (r'[0-9]{10,}', "Long numeric sequences"),
            (r'[a-zA-Z0-9]{8,}-[a-zA-Z0-9]{4,}-[a-zA-Z0-9]{4,}', "UUID-like patterns")
        ]
        suspicious_keywords = ['secure', 'verify', 'update', 'confirm', 'login', 'account', 'suspended', 'limited', 'expire', 'urgent', 'click', 'free']
        warnings = 0
        for pattern, description in suspicious_patterns:
            if re.search(pattern, url, re.IGNORECASE):
                self.print_result("WARNING", f"Suspicious pattern: {description}", "WARNING")
                warnings += 1
        for keyword in suspicious_keywords:
            if keyword in url.lower():
                self.print_result("WARNING", f"Suspicious keyword found: {keyword}", "WARNING")
                warnings += 1
        if warnings == 0:
            self.print_result("SAFE", "No suspicious patterns detected")
            return "SAFE"
        else:
            self.print_result("WARNING", f"Total suspicious indicators: {warnings}", "WARNING")
            return "WARNING"

    def analyze_url(self, url):
        url = self.validate_url(url)
        if not url:
            self.print_result("DANGER", "Invalid URL format!", "DANGER")
            return
        self.print_result("INFO", f"Starting analysis of: {url}")
        domain = urlparse(url).netloc

        virustotal_result = self.submit_url_virustotal(url)
        safebrowsing_result = self.check_google_safebrowsing(url)
        suspicious_patterns_result = self.check_suspicious_patterns(url)
        self.check_redirect_chain(url)
        self.check_ssl_certificate(domain)
        self.check_domain_info(domain)
        analysis_results = {
            "VirusTotal": virustotal_result,
            "SafeBrowsing": safebrowsing_result,
            "Patterns": suspicious_patterns_result
        }

        # Only prompt for download if VirusTotal or SafeBrowsing detect danger/suspicious
        if virustotal_result == "DANGER" or safebrowsing_result == "DANGER":
            download_decision = input("Threat detected! Do you want to download the file anyway? (yes/no): ")
        elif virustotal_result == "WARNING" or safebrowsing_result == "WARNING":
            download_decision = input("Suspicious activity detected! Do you want to download the file? (yes/no): ")
        else:
            self.print_result("INFO", "No critical threats detected. Proceeding to download the file.")
            download_decision = 'yes'

        if download_decision.lower() == 'yes':
            file_path, file_hash = self.download_file(url)
            if file_path:
                self.print_result("INFO", f"File downloaded successfully: {file_path}")
                file_type_result = "Unknown"  # Implement if you want file type detection
                sig_result = self.perform_signature_analysis(file_path)
                analysis_results.update({
                    "FileType": file_type_result,
                    "PGP": sig_result,
                    "SHA256": file_hash
                })
                self.print_result("INFO", f"File hash (SHA-256): {file_hash}")
        else:
            self.print_result("INFO", "Download aborted by user.", "WARNING")

        self.generate_report(url)
        self.save_json_report(url, analysis_results)
def main():
    if len(sys.argv) != 2:
        print("Usage: python3 security_analyzer.py <URL>")
        print("Example: python3 security_analyzer.py https://example.com")
        sys.exit(1)

    analyzer = SecurityAnalyzer()
    url = sys.argv[1]
    try:
        analyzer.analyze_url(url)
    except KeyboardInterrupt:
        print("\n\n⚠️  Analysis interrupted by user")
    except Exception as e:
        print(f"\n❌ Unexpected error: {str(e)}")

if __name__ == "__main__":
    main()
