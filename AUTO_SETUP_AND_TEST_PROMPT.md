# 🚀 PROXSYNTH MCP — AUTOMATED SETUP & VALIDATION PROMPT

Dokumen ini berisi instruksi master prompt yang dapat langsung diberikan kepada AI Coding/Pentesting Agent (**Claude Code**, **OpenCode**, **Cursor**, **Windsurf**, **Hermes**, **Antigravity**, dll.) sesaat setelah pengguna melakukan `git clone` repositori Proxynth.

---

## 📋 Master Prompt (Copy & Paste ke Claude Code / OpenCode / Agent)

Salin seluruh teks di bawah ini ke dalam sesi prompt agent Anda:

```markdown
Anda adalah Autonomous Security & DevOps Agent. Saya baru saja melakukan `git clone` repositori Proxynth ini. 
Tugas Anda adalah:
1. Menjalankan auto-instalasi environment Proxynth MCP di sistem ini.
2. Memastikan konfigurasi MCP Client terpasang dan terhubung dengan benar (Hexagon / Power / Full Mode).
3. Menjalankan backend Proxynth Dashboard & Interception Proxy.
4. Melakukan validasi pengujian fungsional tools Proxynth v0.3.2 secara end-to-end terhadap target uji:
   👉 https://juice-shop.herokuapp.com/#/ (atau WebGoat lokal di http://127.0.0.1:8080/WebGoat)

Lakukan seluruh tahapan berikut secara berurutan dan mandiri:

### TAHAP 1: DETEKSI SISTEM & AUTO-INSTALLATION
1. Periksa OS saat ini (Windows vs Linux/WSL2).
2. Jalankan script auto-installer resmi Proxynth:
   - Jika di Windows: Jalankan `install.bat` (atau `powershell.exe -ExecutionPolicy Bypass -File .\install.ps1`).
   - Jika di Linux/WSL2: Jalankan `chmod +x install.sh run.sh && ./install.sh`.
3. Pastikan virtual environment (`venv`) telah terbuat dan seluruh dependensi di `requirements.txt` (termasuk FastAPI, Uvicorn, Playwright Chromium, dan Cryptography) terpasang tanpa error.
4. Jalankan regression test suite untuk memastikan sistem beroperasi 100%:
   `.\venv\Scripts\python.exe -m unittest discover -s tests`

### TAHAP 2: KONFIGURASI MCP CLIENT
1. Periksa file konfigurasi MCP client Anda (`mcp_config.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, atau `~/.config/opencode/opencode.json`).
2. Daftarkan server `proxsynth` dengan format berikut (Cognitive Hexagon Mode aktif):
   ```json
   {
     "mcpServers": {
       "proxsynth": {
         "command": "<PATH_KE_PYTHON_VENV>",
         "args": [
           "<PATH_KE_MCP_SERVER_PY>"
         ],
         "env": {
           "PROXSYNTH_TOOL_MODE": "hexagon",
           "PROXSYNTH_BACKEND_URL": "http://127.0.0.1:8000",
           "PROXSYNTH_PROJECT": "default",
           "PYTHONIOENCODING": "utf-8"
         }
       }
     }
   }
   ```

### TAHAP 3: MENJALANKAN DASHBOARD & PROXY
1. Jalankan server dashboard Proxynth di background pada port 8000 (Forward Proxy otomatis aktif di port 8088):
   - Windows: `.\run.ps1 dashboard` atau `run.bat dashboard`
   - Linux/WSL2: `./run.sh dashboard`
2. Lakukan pengecekan HTTP GET ke `http://127.0.0.1:8000/api/stats` untuk memastikan dashboard merespons HTTP 200.

### TAHAP 4: ATURAN OPERASIONAL PENTEST (STRICT PROTOCOL)
Mulai saat ini, seluruh aktivitas pengujian WAJIB melalui Proxynth MCP Gateway:
- DILARANG menggunakan raw `curl` langsung di shell tanpa proxy.
- Gunakan `proxsynth_traffic` atau `send_http_request` untuk seluruh HTTP traffic (menghasilkan Log ID, status, headers, preview body).
- Gunakan `proxsynth_recon` untuk memetakan attack surface, mining file JavaScript, dan mendeteksi tech stack.
- Gunakan `proxsynth_audit` untuk menjalankan audit kerentanan (fuzzing kontekstual berbasis Swissky Payloads, BOLA neighbor offset replay, BFLA, dan logic flaws).
- Gunakan `proxsynth_verify_and_export` untuk membuktikan kerentanan melalui Ground-Truth Oracles (Playwright Chromium DOM screenshot & 3-point diff) dan mengekspor Nuclei v2/v3 YAML / SARIF v2.1.0.
- Gunakan `proxsynth_execute` untuk seluruh utilitas command-line terminal yang dirouting via proxy :8088.

### TAHAP 5: VALIDASI END-TO-END TOOLS TERHADAP TARGET
Eksekusi pengujian validasi berikut secara berurutan menggunakan tool Proxynth MCP:

1. [TOOL 1: proxsynth_recon - Surface Discovery]
   - Panggil `proxsynth_recon(target="https://juice-shop.herokuapp.com/#/", mode="spider")`.
   - Verifikasi bahwa endpoints berhasil ditemukan dan tech stack teridentifikasi.

2. [TOOL 2: proxsynth_traffic - Baseline & Anomaly Diff]
   - Panggil `proxsynth_traffic(url="https://juice-shop.herokuapp.com/rest/products/search?q=apple", action="send")`.
   - Simpan `log_id` yang dihasilkan sebagai bukti ground-truth traffic.

3. [TOOL 3: proxsynth_audit - Swissky Vault Fuzzing & BOLA Matrix]
   - Panggil `proxsynth_audit(target_url="https://juice-shop.herokuapp.com/rest/products/search", vuln_focus="sqli", params="q=apple%27%29%29--")`.
   - Verifikasi bahwa payload dari Swissky vault dieksekusi dengan evaluasi soft-error orakel.

4. [TOOL 4: proxsynth_verify_and_export - Anti-Hallucination Proof & Export]
   - Panggil `proxsynth_verify_and_export(log_id=<LOG_ID>, format="nuclei")`.
   - Verifikasi bahwa orakel menguji integritas temuan dan menghasilkan template Nuclei YAML yang dapat direproduksi.

5. [TOOL 5: proxsynth_harness_state - Live Working Memory]
   - Panggil `proxsynth_harness_state(action="summary")`.
   - Konfirmasi bahwa frontier pengujian tercatat rapi (~120 tokens) tanpa amnesia.

### TAHAP 6: LAPORAN STATUS AKHIR
Tampilkan ringkasan verifikasi yang mencakup:
- Status instalasi Proxynth environment (46/46 unit tests OK).
- Status koneksi MCP Server & Dashboard (HTTP 200).
- Ringkasan hasil eksekusi 5 tools di atas (Log ID, Findings, Oracle Verdict).
- Konfirmasi bahwa traffic dan findings telah muncul di Cyberpunk SOC Dashboard (http://127.0.0.1:8000).
```
