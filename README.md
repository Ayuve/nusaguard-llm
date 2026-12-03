# NusaGuard

**Indonesian LLM Security Gateway for IT Helpdesk**

> 🚧 Status: MVP berjalan (pengumpulan dataset Indonesia penuh & evaluasi lanjutan sedang berlangsung)

NusaGuard adalah gateway yang dirancang untuk mengurangi risiko *prompt injection*
dan kebocoran data pribadi pada asisten AI helpdesk IT berbahasa Indonesia.

## Rencana & Progres Fitur
- [x] Sensor data pribadi (NIK, email, nomor HP, token rahasia)
- [x] Deteksi prompt injection langsung dan tidak langsung (rules + TF-IDF Logistic Regression)
- [x] Persetujuan admin untuk aksi berisiko (*human-in-the-loop*)
- [x] Log audit SQLite tanpa menyimpan data pribadi asli + metrik latensi p50/p95
- [x] Dashboard monitoring & simulator (Streamlit) + REST API (FastAPI)
- [ ] Pelengkapan dataset Indonesia (~1.000 baris) & evaluasi penuh Eksperimen A/B/C + PIJAR-ID

## Arsitektur
Input/tiket → Sensor PII → Deteksi Injection → LLM API → Cek Output & Aksi → Log SQLite → Hasil

## Tech Stack
Python · FastAPI · scikit-learn · SQLite · Streamlit

## Dataset
- [neuralchemy/Prompt-injection-dataset](https://huggingface.co/datasets/neuralchemy/Prompt-injection-dataset) (`core`, Inggris, baseline)
- `data/id_helpdesk_sample.csv` (sampel starter helpdesk Indonesia & PII sintetis; akan diperluas menjadi ~1.000 baris)
- Set uji eksternal PIJAR-ID (khusus evaluasi, tidak dipakai melatih)

## Instalasi & Menjalankan (Windows)
```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# 1. Latih model baseline / jalankan eksperimen
python train_baseline.py
# atau untuk menjalankan Eksperimen A, B, dan C:
# python train_experiments.py --use-hf

# 2. Jalankan UI Dashboard (Streamlit)
streamlit run app.py

# 3. (Opsional) Jalankan REST API (FastAPI)
uvicorn api:app --reload

# 4. Jalankan unit test UC1-UC6
python -m unittest discover -s tests -v
```

## Evaluasi
Evaluasi penuh (Eksperimen A, B, C) sedang dipersiapkan. Ukuran yang akan dilaporkan:
*Recall* serangan, *false positive rate* (FPR), *precision/recall* per jenis PII, serta latensi tambahan gateway `p50` dan `p95`.

## Keterbatasan
Filter ini mengurangi risiko, tetapi tidak menjamin semua serangan terdeteksi.
Gunakan hanya data sintetis saat pengujian.
