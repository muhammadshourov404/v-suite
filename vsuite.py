#!/usr/bin/env python3
"""
V-SUITE - All-in-One Ethical Web Security, Bug Bounty Recon & Cryptography Toolkit
Author  : V4MPIR3 (https://github.com/muhammadshourov404)
Version : 1.0.0
License : MIT (Open Source)
"""

import argparse
import concurrent.futures
import getpass
import hashlib
import html
import json
import math
import os
import re
import shutil
import string
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

# ANSI Colors
RED = "\033[1;31m"
GREEN = "\033[1;32m"
CYAN = "\033[1;36m"
YELLOW = "\033[1;33m"
GRAY = "\033[0;90m"
WHITE = "\033[1;37m"
RESET = "\033[0m"

VERSION = "1.0.0"
AUTHOR = "V4MPIR3"
GITHUB = "https://github.com/muhammadshourov404"
UA = f"V-SUITE/{VERSION} (Authorized Security & Crypto Toolkit; +{GITHUB})"

DEFAULT_SENSITIVE_PATHS = [
    (".env", "CRITICAL", "Environment secrets / API keys / DB credentials"),
    (".git/HEAD", "CRITICAL", "Exposed Git repository source code"),
    (".git/config", "CRITICAL", "Exposed Git config & remote URLs"),
    ("wp-config.php.bak", "CRITICAL", "WordPress config backup file"),
    ("config.php.bak", "CRITICAL", "PHP configuration backup file"),
    ("backup.zip", "HIGH", "Site backup archive exposed"),
    ("backup.sql", "CRITICAL", "Database SQL dump exposed"),
    ("db.sql", "CRITICAL", "Database dump exposed"),
    ("phpinfo.php", "MEDIUM", "PHP environment & server info disclosure"),
    (".htaccess", "MEDIUM", "Apache rewrite & access rules exposed"),
    ("server-status", "MEDIUM", "Apache server status page exposed"),
    ("swagger.json", "INFO", "OpenAPI / Swagger API specification"),
    ("openapi.json", "INFO", "OpenAPI specification exposed"),
    ("api-docs", "INFO", "API documentation endpoint"),
    ("graphql", "INFO", "GraphQL endpoint detected"),
    ("admin/", "INFO", "Admin login/panel path"),
    ("login/", "INFO", "Authentication portal"),
    ("robots.txt", "INFO", "Crawler directives"),
    ("sitemap.xml", "INFO", "Site structure map"),
    (".well-known/security.txt", "GOOD", "Security disclosure policy"),
]


def show_banner():
    banner = rf"""{RED}
 __   __     ___ _   _ ___ _____ ___ 
 \ \ / /___ / __| | | |_ _|_   _| __|
  \ V /|___|\__ \ |_| || |  | | | _| 
   \_/      |___/\___/|___| |_| |___|{RESET} {CYAN}v{VERSION}{RESET}
{GRAY}──────────────────────────────────────────────────────────{RESET}
 {GREEN}[+] Author  :{RESET} {RED}{AUTHOR}{RESET} ({CYAN}{GITHUB}{RESET})
 {GREEN}[+] Modules :{RESET} {WHITE}Web Security & Recon  |  Crypto & Integrity{RESET}
 {YELLOW}[!] Warning :{RESET} {WHITE}Authorized Targets Only • 100% Real Output{RESET}
{GRAY}──────────────────────────────────────────────────────────{RESET}"""
    print(banner)


def normalize_url(raw: str) -> str:
    url = raw.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url.rstrip("/")


def fetch_url(url: str, timeout: float = 6.0, method: str = "GET") -> tuple[int, int, str, dict]:
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="ignore") if method == "GET" else ""
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, len(body), body, headers
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", errors="ignore") if method == "GET" else ""
        except Exception:
            pass
        return e.code, len(body), body, {}
    except Exception:
        return 0, 0, "", {}


# ==========================================================
# MODULE 1: WEB PATH & MISCONFIGURATION AUDITOR (dir)
# ==========================================================
def run_dir_audit(target: str, wordlist_path: str | None = None, threads: int = 25, timeout: float = 5.0, out_file: str | None = None):
    base_url = normalize_url(target)
    print(f"\n{WHITE}[*] WEB PATH & MISCONFIGURATION AUDITOR{RESET}")
    print(f"{GRAY}──────────────────────────────────────────────────────────{RESET}")
    print(f" {CYAN}[*]{RESET} Target URL : {WHITE}{base_url}{RESET}")

    _, baseline_len, _, _ = fetch_url(f"{base_url}/vsuite_nonexistent_404_check_99182", timeout=timeout, method="GET")
    print(f" {CYAN}[*]{RESET} Soft-404 Baseline Length: {GRAY}{baseline_len} bytes{RESET}")

    paths_to_check = []
    if wordlist_path:
        try:
            with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    p = line.strip().lstrip("/")
                    if p and not p.startswith("#"):
                        paths_to_check.append((p, "INFO", "Custom wordlist path"))
        except OSError as e:
            print(f" {RED}[✘] Could not read wordlist: {e}{RESET}")
            return
    else:
        paths_to_check = DEFAULT_SENSITIVE_PATHS

    print(f" {CYAN}[*]{RESET} Auditing {WHITE}{len(paths_to_check)}{RESET} paths with {WHITE}{threads}{RESET} threads...\n")
    print(f" {WHITE}{'STATUS':<8} {'RISK':<10} {'SIZE':<9} {'PATH & DESCRIPTION'}{RESET}")
    print(f" {GRAY}{'─'*56}{RESET}")

    findings = []
    lock = threading.Lock()

    def check_item(item):
        path, risk, desc = item
        full_url = f"{base_url}/{path}"
        status, size, _, _ = fetch_url(full_url, timeout=timeout, method="GET")
        if status in (200, 301, 302, 401, 403):
            if status == 200 and baseline_len > 0 and abs(size - baseline_len) < 35:
                return
            with lock:
                findings.append({"url": full_url, "status": status, "risk": risk, "size": size, "desc": desc})
                st_col = GREEN if status == 200 else (YELLOW if status in (301, 302) else CYAN)
                rk_col = RED if risk in ("CRITICAL", "HIGH") else (YELLOW if risk == "MEDIUM" else (GREEN if risk == "GOOD" else GRAY))
                print(f" {st_col}{status:<8}{RESET} {rk_col}{risk:<10}{RESET} {GRAY}{str(size)+'B':<9}{RESET} {WHITE}/{path}{RESET} {GRAY}({desc}){RESET}")

    start = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        ex.map(check_item, paths_to_check)

    elapsed = time.time() - start
    print(f"\n {GRAY}{'─'*56}{RESET}")
    print(f" {GREEN}[✔] Audit Complete!{RESET} Found {CYAN}{len(findings)}{RESET} accessible/interesting path(s) in {YELLOW}{elapsed:.2f}s{RESET}.\n")

    if out_file:
        try:
            with open(out_file, "w", encoding="utf-8") as f:
                json.dump({"target": base_url, "findings": findings}, f, indent=4)
            print(f" {GREEN}[✔] Saved to:{RESET} {WHITE}{out_file}{RESET}\n")
        except OSError as e:
            print(f" {RED}[✘] Save failed: {e}{RESET}\n")


# ==========================================================
# MODULE 2: ENDPOINT, JS & LINK HARVESTER (extract)
# ==========================================================
def run_extractor(target: str, timeout: float = 8.0, out_file: str | None = None):
    base_url = normalize_url(target)
    parsed_base = urllib.parse.urlparse(base_url)
    base_domain = parsed_base.netloc

    print(f"\n{WHITE}[*] WEB ENDPOINT, JS & LINK HARVESTER{RESET}")
    print(f"{GRAY}──────────────────────────────────────────────────────────{RESET}")
    print(f" {CYAN}[*]{RESET} Fetching : {WHITE}{base_url}{RESET}")

    status, size, body, _ = fetch_url(base_url, timeout=timeout, method="GET")
    if status == 0 or not body:
        print(f" {RED}[✘] Failed to fetch target HTML.{RESET}\n")
        return

    title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    title = html.unescape(title_m.group(1).strip()) if title_m else "N/A"
    print(f" {CYAN}[*]{RESET} Status   : {GREEN}HTTP {status}{RESET} ({size} bytes) | Title: {WHITE}{title[:45]}{RESET}")

    js_files = sorted(set(re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', body, re.IGNORECASE)))
    full_js_urls = [urllib.parse.urljoin(base_url + "/", j) for j in js_files]

    raw_links = set(re.findall(r'href=["\']([^"\'#]+)["\']', body, re.IGNORECASE))
    emails = sorted(set(re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', body)))
    comments = [c.strip() for c in re.findall(r'<!--(.*?)-->', body, re.DOTALL) if len(c.strip()) > 3]
    forms = re.findall(r'<form[^>]*>', body, re.IGNORECASE)

    api_endpoints = set(re.findall(r'["\'](/(?:api|v1|v2|v3|graphql|auth|admin|user|oauth)[^"\'\s<>]{1,60})["\']', body))
    if full_js_urls:
        print(f" {CYAN}[*]{RESET} Analyzing {WHITE}{min(len(full_js_urls), 10)}{RESET} JavaScript file(s) for API endpoints...")
        def scan_js(js_url):
            st, _, js_body, _ = fetch_url(js_url, timeout=timeout, method="GET")
            if st == 200 and js_body:
                return set(re.findall(r'["\'](/(?:api|v1|v2|v3|graphql|auth|admin|user|oauth)[^"\'\s<>]{1,60})["\']', js_body))
            return set()

        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
            for found_eps in ex.map(scan_js, full_js_urls[:10]):
                api_endpoints.update(found_eps)

    internal_links = []
    external_links = []
    for lk in sorted(raw_links):
        abs_lk = urllib.parse.urljoin(base_url + "/", lk)
        if urllib.parse.urlparse(abs_lk).netloc == base_domain:
            internal_links.append(abs_lk)
        else:
            external_links.append(abs_lk)

    print(f"\n {WHITE}[1] API & HIDDEN ENDPOINTS ({len(api_endpoints)}){RESET}")
    print(f" {GRAY}{'─'*56}{RESET}")
    if api_endpoints:
        for ep in sorted(api_endpoints)[:20]:
            print(f" {GREEN}[+]{RESET} {CYAN}{ep}{RESET}")
    else:
        print(f" {GRAY}[i] No explicit API patterns found in HTML/JS.{RESET}")

    print(f"\n {WHITE}[2] JAVASCRIPT FILES ({len(full_js_urls)}){RESET}")
    print(f" {GRAY}{'─'*56}{RESET}")
    for j in full_js_urls[:10]:
        print(f" {YELLOW}•{RESET} {WHITE}{j[:65]}{RESET}")

    print(f"\n {WHITE}[3] EMAILS, FORMS & HTML COMMENTS{RESET}")
    print(f" {GRAY}{'─'*56}{RESET}")
    print(f" {CYAN}•{RESET} Emails Found   : {GREEN}{', '.join(emails[:5]) if emails else 'None'}{RESET}")
    print(f" {CYAN}•{RESET} Forms Detected : {YELLOW}{len(forms)}{RESET}")
    print(f" {CYAN}•{RESET} HTML Comments  : {WHITE}{len(comments)}{RESET}")
    for c in comments[:3]:
        clean_c = " ".join(c.split())[:60]
        print(f"   {GRAY}↳ <!-- {clean_c} -->{RESET}")

    print(f"\n {WHITE}[4] LINKS SUMMARY{RESET}")
    print(f" {GRAY}{'─'*56}{RESET}")
    print(f" {CYAN}•{RESET} Internal Links : {GREEN}{len(internal_links)}{RESET} | External Links: {YELLOW}{len(external_links)}{RESET}\n")

    if out_file:
        data = {
            "target": base_url,
            "title": title,
            "api_endpoints": sorted(api_endpoints),
            "js_files": full_js_urls,
            "emails": emails,
            "internal_links": internal_links,
            "external_links": external_links,
        }
        try:
            with open(out_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=4)
            print(f" {GREEN}[✔] Extraction saved to:{RESET} {WHITE}{out_file}{RESET}\n")
        except OSError as e:
            print(f" {RED}[✘] Save failed: {e}{RESET}\n")


# ==========================================================
# MODULE 3: CRYPTOGRAPHY & FILE INTEGRITY (crypt)
# ==========================================================
def hash_file_or_text(target: str, is_file: bool, expected_sha256: str | None = None):
    print(f"\n{WHITE}[*] HASH GENERATOR & FILE INTEGRITY CHECKER{RESET}")
    print(f"{GRAY}──────────────────────────────────────────────────────────{RESET}")
    algos = {
        "MD5": hashlib.md5(),
        "SHA-1": hashlib.sha1(),
        "SHA-256": hashlib.sha256(),
        "SHA-512": hashlib.sha512(),
    }

    if is_file:
        if not os.path.isfile(target):
            print(f" {RED}[✘] File not found: {target}{RESET}\n")
            return
        size = os.path.getsize(target)
        print(f" {CYAN}[*]{RESET} File : {WHITE}{target}{RESET} ({GRAY}{size} bytes{RESET})")
        with open(target, "rb") as f:
            while chunk := f.read(65536):
                for h in algos.values():
                    h.update(chunk)
    else:
        print(f" {CYAN}[*]{RESET} Text : {WHITE}{target}{RESET}")
        data = target.encode("utf-8")
        for h in algos.values():
            h.update(data)

    print(f" {GRAY}{'─'*56}{RESET}")
    for name, h in algos.items():
        print(f" {GREEN}{name:<8}:{RESET} {CYAN}{h.hexdigest()}{RESET}")

    if expected_sha256:
        actual = algos["SHA-256"].hexdigest().lower()
        exp = expected_sha256.strip().lower()
        print(f" {GRAY}{'─'*56}{RESET}")
        if actual == exp:
            print(f" {GREEN}[✔] INTEGRITY VERIFIED: File matches expected SHA-256!{RESET}\n")
        else:
            print(f" {RED}[✘] INTEGRITY MISMATCH: File has been modified or corrupted!{RESET}\n")
    else:
        print()


def identify_hash(h_str: str):
    h = h_str.strip()
    print(f"\n{WHITE}[*] HASH IDENTIFIER{RESET}")
    print(f"{GRAY}──────────────────────────────────────────────────────────{RESET}")
    print(f" {CYAN}•{RESET} Input  : {WHITE}{h}{RESET}")
    print(f" {CYAN}•{RESET} Length : {YELLOW}{len(h)} characters{RESET}")

    matches = []
    if h.startswith(("$2a$", "$2b$", "$2y$")) and len(h) == 60:
        matches.append("bcrypt (Blowfish)")
    elif h.startswith("$argon2"):
        matches.append("Argon2 (Modern KDF)")
    elif h.startswith("$6$"):
        matches.append("SHA-512 Crypt (Linux /etc/shadow)")
    elif h.startswith("$5$"):
        matches.append("SHA-256 Crypt (Linux)")
    elif re.fullmatch(r"[a-fA-F0-9]+", h):
        l = len(h)
        if l == 32:
            matches.extend(["MD5", "MD4", "NTLM (Windows)"])
        elif l == 40:
            matches.extend(["SHA-1", "RIPEMD-160"])
        elif l == 56:
            matches.append("SHA-224")
        elif l == 64:
            matches.extend(["SHA-256", "SHA3-256", "BLAKE2s"])
        elif l == 96:
            matches.append("SHA-384")
        elif l == 128:
            matches.extend(["SHA-512", "SHA3-512", "Whirlpool"])

    if matches:
        print(f" {GREEN}[✔] Possible Algorithm(s):{RESET} {CYAN}{', '.join(matches)}{RESET}\n")
    else:
        print(f" {YELLOW}[!] Unknown or custom hash format.{RESET}\n")


def analyze_password(pw: str):
    print(f"\n{WHITE}[*] PASSWORD STRENGTH & ENTROPY ANALYZER{RESET}")
    print(f"{GRAY}──────────────────────────────────────────────────────────{RESET}")
    length = len(pw)
    has_lower = any(c.islower() for c in pw)
    has_upper = any(c.isupper() for c in pw)
    has_digit = any(c.isdigit() for c in pw)
    has_sym = any(c in string.punctuation for c in pw)

    pool = 0
    if has_lower: pool += 26
    if has_upper: pool += 26
    if has_digit: pool += 10
    if has_sym: pool += 32

    entropy = length * math.log2(pool) if (length > 0 and pool > 0) else 0.0

    warnings_list = []
    if length < 8:
        warnings_list.append("Too short (< 8 characters)")
    if len(set(pw)) < length * 0.5:
        warnings_list.append("High character repetition")
    if pw.isdigit():
        warnings_list.append("Numbers only (Very easy to brute-force)")

    if entropy < 35:
        rating, col, crack = "VERY WEAK", RED, "Seconds to Minutes"
    elif entropy < 50:
        rating, col, crack = "WEAK", YELLOW, "Hours to Days"
    elif entropy < 70:
        rating, col, crack = "MODERATE", CYAN, "Months to Years"
    elif entropy < 90:
        rating, col, crack = "STRONG", GREEN, "Centuries+"
    else:
        rating, col, crack = "FORTRESS", GREEN, "Practically Unbreakable"

    print(f" {CYAN}•{RESET} Length       : {WHITE}{length} chars{RESET}")
    print(f" {CYAN}•{RESET} Charsets     : "
          f"{GREEN if has_lower else RED}lower{RESET} | "
          f"{GREEN if has_upper else RED}UPPER{RESET} | "
          f"{GREEN if has_digit else RED}digits{RESET} | "
          f"{GREEN if has_sym else RED}symbols{RESET}")
    print(f" {CYAN}•{RESET} Entropy      : {YELLOW}{entropy:.2f} bits{RESET}")
    print(f" {CYAN}•{RESET} Rating       : {col}{rating}{RESET} (Est. Brute-Force: {WHITE}{crack}{RESET})")
    if warnings_list:
        print(f" {RED}[!] Warnings   :{RESET} {YELLOW}{', '.join(warnings_list)}{RESET}")
    print()


def aes_file_crypto(filepath: str, decrypt: bool = False):
    print(f"\n{WHITE}[*] AES-256-CBC FILE {'DECRYPTOR' if decrypt else 'ENCRYPTOR'} (PBKDF2){RESET}")
    print(f"{GRAY}──────────────────────────────────────────────────────────{RESET}")
    if not shutil.which("openssl"):
        print(f" {RED}[✘] 'openssl' not found. Install via: pkg install -y openssl-tool{RESET}\n")
        return
    if not os.path.isfile(filepath):
        print(f" {RED}[✘] File not found: {filepath}{RESET}\n")
        return

    out_path = filepath[:-4] if (decrypt and filepath.endswith(".enc")) else (filepath + ".dec" if decrypt else filepath + ".enc")
    password = getpass.getpass(f" {CYAN}Enter Passphrase: {RESET}")
    if not password:
        print(f" {RED}[✘] Passphrase cannot be empty.{RESET}\n")
        return
    if not decrypt:
        confirm = getpass.getpass(f" {CYAN}Confirm Passphrase: {RESET}")
        if password != confirm:
            print(f" {RED}[✘] Passphrases do not match.{RESET}\n")
            return

    env = os.environ.copy()
    env["VSUITE_AES_PASS"] = password
    cmd = ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "100000", "-salt", "-in", filepath, "-out", out_path, "-pass", "env:VSUITE_AES_PASS"]
    if decrypt:
        cmd.insert(2, "-d")

    res = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if res.returncode == 0:
        print(f" {GREEN}[✔] Success! Output saved to:{RESET} {WHITE}{out_path}{RESET}\n")
    else:
        print(f" {RED}[✘] Operation failed (Wrong passphrase or corrupted file).{RESET}\n")


def interactive_menu():
    while True:
        show_banner()
        print(f"""
 {WHITE}SELECT A MODULE:{RESET}
 {CYAN}[1]{RESET} {WHITE}Web Path & Sensitive File Auditor{RESET}   {GRAY}(.env, .git, backups, soft-404){RESET}
 {CYAN}[2]{RESET} {WHITE}Web Endpoint, JS & Link Harvester{RESET}   {GRAY}(APIs, JS files, forms, emails){RESET}
 {CYAN}[3]{RESET} {WHITE}Hash Generator & File Integrity{RESET}     {GRAY}(MD5, SHA1, SHA256, SHA512){RESET}
 {CYAN}[4]{RESET} {WHITE}Hash Algorithm Identifier{RESET}           {GRAY}(Identify unknown hash types){RESET}
 {CYAN}[5]{RESET} {WHITE}Password Strength & Entropy Audit{RESET}   {GRAY}(Entropy bits & crack-time){RESET}
 {CYAN}[6]{RESET} {WHITE}AES-256 File Encrypt / Decrypt{RESET}      {GRAY}(Secure PBKDF2 file lock){RESET}
 {RED}[0]{RESET} {WHITE}Exit V-SUITE{RESET}
""")
        choice = input(f" {GREEN}V4MPIR3@v-suite > {RESET}").strip()

        if choice == "1":
            t = input(f" {CYAN}Enter Authorized URL/Domain: {RESET}").strip()
            if t:
                run_dir_audit(t)
        elif choice == "2":
            t = input(f" {CYAN}Enter Authorized URL/Domain: {RESET}").strip()
            if t:
                run_extractor(t)
        elif choice == "3":
            mode = input(f" {CYAN}Hash (1) Text or (2) File? [1/2]: {RESET}").strip()
            if mode == "2":
                fp = input(f" {CYAN}Enter File Path: {RESET}").strip()
                exp = input(f" {CYAN}Expected SHA-256 (Optional, Enter to skip): {RESET}").strip()
                hash_file_or_text(fp, True, exp or None)
            else:
                txt = input(f" {CYAN}Enter Text: {RESET}")
                hash_file_or_text(txt, False)
        elif choice == "4":
            h = input(f" {CYAN}Enter Hash String: {RESET}").strip()
            if h:
                identify_hash(h)
        elif choice == "5":
            pw = getpass.getpass(f" {CYAN}Enter Password to Audit (hidden): {RESET}")
            analyze_password(pw)
        elif choice == "6":
            act = input(f" {CYAN}(1) Encrypt or (2) Decrypt? [1/2]: {RESET}").strip()
            fp = input(f" {CYAN}Enter File Path: {RESET}").strip()
            aes_file_crypto(fp, decrypt=(act == "2"))
        elif choice == "0":
            print(f"\n {GREEN}[✔] Goodbye, {AUTHOR}! Stay Ethical.{RESET}\n")
            break
        else:
            print(f"\n {RED}[✘] Invalid option.{RESET}")

        input(f" {GRAY}Press Enter to return to menu...{RESET}")
        os.system("clear")


def main():
    parser = argparse.ArgumentParser(
        prog="v-suite",
        description=f"V-SUITE v{VERSION} - Web Security & Cryptography Toolkit by {AUTHOR}",
        epilog="Run without arguments for Interactive Menu Mode!"
    )
    parser.add_argument("-v", "--version", action="version", version=f"v-suite {VERSION} by {AUTHOR}")
    sub = parser.add_subparsers(dest="cmd")

    p_dir = sub.add_parser("dir", help="Web Path & Sensitive File Auditor")
    p_dir.add_argument("-u", "--target", required=True, help="Authorized URL or Domain")
    p_dir.add_argument("-w", "--wordlist", help="Custom wordlist file")
    p_dir.add_argument("-T", "--threads", type=int, default=25, help="Threads (Default: 25)")
    p_dir.add_argument("-o", "--output", help="Save JSON report")

    p_ext = sub.add_parser("extract", help="Web Endpoint, JS & Link Harvester")
    p_ext.add_argument("-u", "--target", required=True, help="Authorized URL or Domain")
    p_ext.add_argument("-o", "--output", help="Save JSON report")

    p_hash = sub.add_parser("hash", help="Generate hashes or verify file integrity")
    p_hash.add_argument("input", help="Text string or file path")
    p_hash.add_argument("-f", "--file", action="store_true", help="Treat input as a file path")
    p_hash.add_argument("-c", "--check", help="Expected SHA-256 hash to verify integrity")

    p_id = sub.add_parser("id", help="Identify a hash algorithm")
    p_id.add_argument("hash_str", help="Hash string to identify")

    p_pw = sub.add_parser("pw", help="Analyze password strength & entropy")
    p_pw.add_argument("password", help="Password to analyze")

    p_enc = sub.add_parser("enc", help="Encrypt a file with AES-256-CBC")
    p_enc.add_argument("file", help="File to encrypt")
    p_dec = sub.add_parser("dec", help="Decrypt an AES-256-CBC encrypted file")
    p_dec.add_argument("file", help="File to decrypt")

    args = parser.parse_args()

    if not args.cmd:
        try:
            interactive_menu()
        except KeyboardInterrupt:
            print(f"\n\n {YELLOW}[!] Exiting V-SUITE cleanly...{RESET}\n")
        return

    show_banner()
    if args.cmd == "dir":
        run_dir_audit(args.target, args.wordlist, args.threads, out_file=args.output)
    elif args.cmd == "extract":
        run_extractor(args.target, out_file=args.output)
    elif args.cmd == "hash":
        hash_file_or_text(args.input, args.file, args.check)
    elif args.cmd == "id":
        identify_hash(args.hash_str)
    elif args.cmd == "pw":
        analyze_password(args.password)
    elif args.cmd == "enc":
        aes_file_crypto(args.file, decrypt=False)
    elif args.cmd == "dec":
        aes_file_crypto(args.file, decrypt=True)


if __name__ == "__main__":
    main()
