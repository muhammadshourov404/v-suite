# V-SUITE (v1.0.0)
**All-in-One Ethical Web Security, Bug Bounty Recon & Cryptography Toolkit**  
Built by **V4MPIR3** (`muhammadshourov404`)

### ⚠️ Legal & Ethical Disclaimer
> Strictly for educational labs and **authorized security auditing**. Never test targets without explicit permission.

### 🚀 Installation (Termux / Linux)
```bash
pkg install -y python openssl-tool git
git clone https://github.com/muhammadshourov404/v-suite.git
cd v-suite
chmod +x vsuite.py
python3 vsuite.py



# Audit sensitive web paths (with Soft-404 protection)
python3 vsuite.py dir -u https://example.com

# Harvest API endpoints & JS links
python3 vsuite.py extract -u https://example.com

# Generate file hashes & verify SHA-256 integrity
python3 vsuite.py hash myfile.zip -f -c <expected_sha256>

# Identify unknown hash
python3 vsuite.py id 5d41402abc4b2a76b9719d911017c592

# Password entropy & strength audit
python3 vsuite.py pw "MyStrong@Pass123"

# AES-256-CBC File Encryption / Decryption
python3 vsuite.py enc secret.txt
python3 vsuite.py dec secret.txt.enc
