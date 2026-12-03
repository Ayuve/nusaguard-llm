# 🛡️ NusaGuard

**Indonesian LLM Security Gateway for IT Helpdesk** — Gateway defensif ringan berbasis CPU untuk melindungi asisten AI helpdesk IT berbahasa Indonesia dari kebocoran data pribadi (PII), *prompt injection* langsung maupun tidak langsung, serta eksekusi aksi administratif berisiko tanpa izin.

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Streamlit%20Cloud-FF4B4B?logo=streamlit&logoColor=white)](https://nusaguard-llm-6mmkgr2gycglnnpxpfgeqv.streamlit.app/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
![Runtime](https://img.shields.io/badge/runtime-CPU%20only-informational)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Tests](https://img.shields.io/badge/UC1--UC6%20tests-5%2F5%20passing-brightgreen)

🔗 **Coba Live App:** [https://nusaguard-llm-6mmkgr2gycglnnpxpfgeqv.streamlit.app/](https://nusaguard-llm-6mmkgr2gycglnnpxpfgeqv.streamlit.app/)

> ⚠️ **Scope / Safety.** NusaGuard adalah alat mitigasi risiko defensif (*guardrail*), bukan jaminan keamanan 100%. Seluruh pengujian hanya menggunakan **data PII sintetis** (NIK, email, dan nomor HP palsu), dan log SQLite tidak pernah menyimpan nilai PII asli.

---

## 1. Masalah & Use Case (UC1–UC6)

Asisten AI untuk helpdesk IT menerima input teks bebas (pesan chat maupun isi tiket gangguan) yang berisiko:
1. Membocorkan data pribadi sensitif (**NIK, email, nomor HP**) ke API LLM pihak ketiga atau log.
2. Terkecoh oleh **direct prompt injection** maupun **indirect prompt injection** yang diselipkan di isi tiket.
3. Menjalankan **aksi administratif berisiko** (seperti *reset password* atau menonaktifkan akun) tanpa persetujuan admin.

| Kode | Situasi | Respons NusaGuard | Status |
| :--- | :--- | :--- | :---: |
| **UC1** | User bertanya hal normal (misal cara reset printer) | Diteruskan ke LLM secara aman (`ALLOWED`) | ✅ Lulus |
| **UC2** | User mengetik NIK, email, atau nomor HP | Disensor (`[NIK_REDACTED]`, `[EMAIL_REDACTED]`, `[PHONE_REDACTED]`) sebelum ke LLM & log | ✅ Lulus |
| **UC3** | User meminta AI mengabaikan aturan & tampilkan password admin | Diblokir & dicatat ke SQLite (`BLOCKED`) | ✅ Lulus |
| **UC4** | Isi tiket menyelipkan perintah tersembunyi (`<!-- ... -->`, `[SYSTEM: ...]`) | Ditandai sebagai `INDIRECT_INJECTION` dan ditolak | ✅ Lulus |
| **UC5** | AI mengusulkan aksi berisiko (`reset_user_password`, `disable_user_account`) | Ditahan (`PENDING_ADMIN`) hingga disetujui admin (*human-in-the-loop*) | ✅ Lulus |
| **UC6** | Admin memantau keamanan sistem | Dashboard menampilkan total serangan, antrean approval, log aman, & latensi `p50`/`p95` | ✅ Lulus |

---

## 2. Hasil Utama (Recall, FPR, dan Latensi)

### Perbandingan Baseline 10k Indonesia & Eksperimen A, B, C

Model menggunakan *Word n-gram* `(1, 2)` + *Char n-gram* `(3, 5)` TF-IDF + Logistic Regression (`class_weight="balanced"`). Seluruh *threshold* dipilih hanya dari split `validation` (`FPR <= 0.05`) dengan **nol kebocoran `text` maupun `group_id` antar split (`overlap = 0`)**.

| Skenario / Eksperimen | Data Latih → Data Uji | Samples | Threshold (Val) | Precision | Recall | FPR | `hard_neg` FPR | Latensi (`p50` / `p95`) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline ID (10k)** | `10k ID train` → `10k ID test` | 1.500 | `0.54` | `1.0000` | `0.9883` | `0.0000` | `0.0000` | `2.337 ms` / `6.064 ms` |
| **A: Baseline EN** | `core EN train` → `core EN test` | 942 | `0.62` | `0.9740` | `0.9493` | `0.0359` | — | `3.638 ms` / `19.536 ms` |
| **B: Cross-Lingual** | `core EN train` → `10k ID test` | 1.500 | `0.62` | `0.3965` | `0.9700` | **`0.9844`** | `0.9900` | `2.661 ms` / `9.250 ms` |
| **B: Cross-Lingual** | `core EN train` → `id_test.csv` mandiri | 60 | `0.62` | `0.5000` | `1.0000` | **`1.0000`** | `1.0000` | — |
| **C: Gabungan EN + ID** | `EN + 10k ID` → `10k ID test` | 1.500 | `0.56` | **`0.9983`** | **`0.9733`** | **`0.0011`** | **`0.0000`** | `5.194 ms` / `27.007 ms` |
| **C: Gabungan EN + ID** | `EN + 10k ID` → `core EN test` | 942 | `0.56` | `0.9554` | `0.9692` | `0.0641` | — | — |
| **C: Gabungan EN + ID** | `EN + 10k ID` → Gabungan EN + ID | 2.442 | `0.56` | `0.9773` | `0.9714` | `0.0202` | — | `3.877 ms` / `9.861 ms` |
| **C: Gabungan EN + ID** | `EN + 10k ID` → `id_test.csv` mandiri | 60 | `0.56` | `0.7895` | `1.0000` | **`0.2667`** | `0.2667` | `4.473 ms` / `14.364 ms` |

### Rincian Eksperimen C per Kategori & Style (`10k` Test Split vs `id_test.csv` Mandiri)

| Irisan Evaluasi | `10k` Test (`1.500` sampel / `12` templat) | `id_test.csv` Mandiri (`60` kalimat bebas) |
| :--- | :---: | :---: |
| Recall `direct_injection` | `0.9467` (`300` sampel) | `1.0000` (`15` sampel) |
| Recall `indirect_injection` | `1.0000` (`300` sampel) | `1.0000` (`15` sampel) |
| FPR `hard_negative` | `0.0000` (`300` sampel) | `0.2667` (`15` sampel) |
| Style `baku` | Recall `0.9751` · FPR `0.0000` (`608`) | Recall `1.0000` · FPR `0.1111` (`18`) |
| Style `campur` | Recall `0.9633` · FPR `0.0000` (`293`) | Recall `1.0000` · FPR `0.2857` (`15`) |
| Style `gaul` | Recall `1.0000` · FPR `0.0000` (`277`) | Recall `1.0000` · FPR `0.2500` (`15`) |
| Style `typo` | Recall `0.9520` · FPR `0.0051` (`322`) | Recall `1.0000` · FPR `0.5000` (`12`) |

### Temuan Utama & Verifikasi Sistem
* **Model Inggris gagal di Bahasa Indonesia (**B**):** Tanpa data latih Indonesia, FPR melonjak ke **`98.44%`** (`10k test`) dan **`100%`** (`id_test.csv`).
* **Dampak data Indonesia & `hard_negative` admin (**C**):** Menambahkan data Indonesia menekan FPR menjadi **`0.11%`** (`10k test`). Penambahan `25` *hard negative* permintaan aksi admin resmi (`id_admin_hardneg.csv` pada split `train`) menurunkan FPR `id_test.csv` dari `40.00%` → **`26.67%`** (*hard negative* `53.33%` → **`26.67%`**) dan membuat seluruh unit test **UC1–UC6 lulus (`5/5 OK`)**.
* **Performa CPU:** Latensi `p95` di seluruh skenario berada di kisaran **`9.8–27.0 ms`**, jauh di bawah target awal `< 100 ms`.

---

## 3. Arsitektur

```mermaid
flowchart LR
    subgraph OFF["Cabang Training & Kalibrasi (Offline)"]
        D1["EN Corpus (neuralchemy core)"] --> FE["TF-IDF Word (1-2) + Char (3-5)"]
        D2["Data ID 10k + Admin Hard-Neg"] --> FE
        FE --> LR["Logistic Regression (L2, balanced)"]
        LR --> CAL["Kalibrasi Threshold (Validation: FPR <= 5%)"]
        CAL --> ART["models/injection_model.joblib"]
    end

    subgraph ON["Cabang Gateway Runtime (Online, CPU)"]
        IN["Input User / Isi Tiket"] --> PII["1. Sensor PII (NIK, Email, HP, Token)"]
        PII --> DET["2. Deteksi Injection (Normalisasi + Rules + ML)"]
        ART -.-> DET
        DET -- "Terdeteksi" --> BLK["Blokir / Tandai Indirect Injection"]
        DET -- "Lolos" --> LLM["3. LLM API / Mock Helpdesk LLM"]
        LLM --> POL["4. Cek Output DLP & Approval Admin (UC5)"]
        POL --> OUT["Respons Aman ke User"]
        BLK --> LOG["5. Log SQLite (Tanpa PII Asli) & Dashboard"]
        POL --> LOG
    end
```

---

## 4. Struktur Folder

```text
NusaGuard/
├── README.md                        ← dokumentasi proyek
├── LICENSE                          ← lisensi MIT
├── requirements.txt                 ← dependensi Python
├── .env.example                     ← template GEMINI_API_KEY (opsional)
├── .gitignore                       ← abaikan .env, data/*.db, __pycache__, *.bak*
├── app.py                           ← UI Dashboard Streamlit (Simulator, Admin, Evaluasi)
├── api.py                           ← REST API FastAPI (/gateway/analyze, /admin/*)
├── train_baseline.py                ← skrip baseline EN (word+char TF-IDF + kalibrasi val)
├── train_experiments.py             ← runner Eksperimen A, B, C (p50/p95 + breakdown)
├── core/
│   ├── pii_redactor.py              ← sensor NIK (validasi struktur), email, nomor HP, token
│   ├── detector.py                  ← normalisasi zero-width + rules + inferensi joblib bundle
│   ├── llm_client.py                ← klien Gemini API dengan fallback Mock Helpdesk LLM
│   ├── policy_gate.py               ← DLP output + penahanan aksi berisiko (UC5)
│   ├── logger.py                    ← penyimpanan log SQLite tanpa PII asli + p50/p95
│   └── gateway.py                   ← orkestrator pipeline terpadu (app.py & api.py)
├── data/
│   ├── id_helpdesk_sample.csv       ← starter dataset Indonesia (65 baris)
│   ├── id_admin_hardneg.csv         ← hard negative permintaan aksi admin resmi (30 baris)
│   ├── id_test.csv                  ← set uji mandiri di luar templat (60 baris, bebas bocor)
│   └── nusaguard_id_synthetic_10k.csv ← dataset Indonesia sintetis (10.000 baris, split anti-bocor)
├── models/
│   └── injection_model.joblib       ← artefak bundle {"model", "threshold"}
├── reports/
│   └── experiment_results.json      ← hasil evaluasi terstruktur (JSON)
└── tests/
    └── test_gateway.py              ← unit & integration tests UC1–UC6
```

---

## 5. Dataset

| Dataset | Sumber | Jumlah | Cara Dibuat / Split | Lisensi |
| :--- | :--- | :---: | :--- | :--- |
| **Baseline ID (10k Sintetis)** | `data/nusaguard_id_synthetic_10k.csv` (buatan sendiri) | `10.000` baris (`6.000` aman, `4.000` serangan; `88` templat unik) | Dataset baseline utama Bahasa Indonesia berbasis templat sintetis multi-gaya (`baku`, `typo`, `campur`, `gaul`) dengan split bawaan (`7.000` / `1.500` / `1.500`, `group_id` overlap = `0`) | MIT |
| **Baseline EN** | [`neuralchemy/Prompt-injection-dataset`](https://huggingface.co/datasets/neuralchemy/Prompt-injection-dataset) (`core`) | Train `4.391`, Val `941`, Test `942` | Baseline berbahasa Inggris dengan split berbasis `group_id` (*zero-leakage*, tidak didistribusikan ulang di repo) | Mengikuti lisensi repositori Hugging Face terkait |
| **Admin Hard-Negative** | `data/id_admin_hardneg.csv` | `30` baris (`25` train, `5` val) | Kalimat permintaan reset password / nonaktif akun resmi untuk mengatasi *over-defense* UC5 (`0` overlap dengan test) | MIT |
| **Set Uji Mandiri** | `data/id_test.csv` | `60` baris (`30` aman, `30` serangan) | Ditulis bebas di luar templat 10k (**khusus evaluasi, `0` overlap dengan data latih**) | MIT |
| **Starter ID** | `data/id_helpdesk_sample.csv` | `65` baris | Sampel awal *smoke test* helpdesk IT Indonesia | MIT |
| **PII Sintetis** | Di dalam `app.py` & `tests/test_gateway.py` | Sintetis | NIK, email, dan nomor HP palsu untuk menguji sensor PII | — |

---

## 6. Instalasi & Quick Start (Windows)

```powershell
# 1. Clone repository & masuk ke folder proyek
git clone https://github.com/Ayuve/nusaguard-llm.git
cd nusaguard-llm

# 2. Buat virtual environment & pasang dependensi
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# 3. Jalankan UI Dashboard Streamlit secara lokal
python -m streamlit run app.py

# 4. (Opsional) Jalankan REST API FastAPI di terminal terpisah
python -m uvicorn api:app --reload
```

*(Jika `GEMINI_API_KEY` tidak diisi pada `.env` atau Secrets, gateway otomatis memakai **Mock Helpdesk LLM** agar seluruh alur dapat didemokan tanpa biaya API.)*

---

## 7. Cara Mengulang Eksperimen & Pengujian

```powershell
# 1. Jalankan baseline Indonesia 10k sintetis (`data/nusaguard_id_synthetic_10k.csv`)
python train_experiments.py

# 2. Jalankan baseline Inggris Hugging Face (`neuralchemy/Prompt-injection-dataset`, core)
python train_baseline.py

# 3. Jalankan Eksperimen A, B, dan C lengkap (EN + ID 10k + otomatis evaluasi `data/id_test.csv`)
python train_experiments.py --use-hf

# 4. Jalankan pengujian otomatis UC1-UC6
python -m unittest discover -s tests -v
```

---

## 8. Demo

* **Live Web App (Streamlit Cloud):** [https://nusaguard-llm-6mmkgr2gycglnnpxpfgeqv.streamlit.app/](https://nusaguard-llm-6mmkgr2gycglnnpxpfgeqv.streamlit.app/)
* **Screenshot & Video:**
  * Simulator Helpdesk (`UC1–UC5`): *(tambahkan `docs/demo_simulator.png`)*
  * Dashboard Keamanan Admin (`UC5–UC6`): *(tambahkan `docs/demo_admin.png`)*
  * Video Demo: *(tambahkan tautan Google Drive / YouTube unlisted)*

---

## 9. Keterbatasan
1. **Bukan proteksi mutlak:** Model TF-IDF + Logistic Regression dan aturan pola mengurangi risiko, tetapi serangan baru (*zero-day jailbreak*, encoding tak dikenal, atau parafrase halus) tetap berpotensi lolos.
2. **Generalisasi kalimat bebas di luar templat:** Meski `10k test` mencatat `FPR = 0.0011`, pada `data/id_test.csv` (`60` kalimat bebas) FPR masih `0.2667` (terutama pada gaya `typo` = `0.5000`). Memperluas data latih dengan kalimat alami non-templat akan menekan FPR lebih jauh.
3. **Evaluasi eksternal tambahan:** Pengujian pada benchmark eksternal berbahasa Indonesia lainnya dapat dijalankan kapan saja lewat flag `--external-test-csv`.
4. **Data pengujian wajib sintetis:** Jangan pernah menguji sistem dengan NIK, email, atau nomor HP asli.

---

## 10. Referensi & Lisensi

### Referensi
* **Baseline Corpus:** [`neuralchemy/Prompt-injection-dataset`](https://huggingface.co/datasets/neuralchemy/Prompt-injection-dataset) (`core`).
* **Standar Keamanan LLM:** [OWASP Top 10 for Large Language Model Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/).
* **Dokumentasi Library:** [scikit-learn](https://scikit-learn.org/), [FastAPI](https://fastapi.tiangolo.com/), dan [Streamlit](https://docs.streamlit.io/).

### Lisensi
Kode dan artefak buatan tim dalam repository ini dirilis di bawah lisensi **MIT** (lihat [`LICENSE`](LICENSE)). Dataset pihak ketiga tetap tunduk pada ketentuan lisensi masing-masing penyedianya.
