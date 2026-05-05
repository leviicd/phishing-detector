# Pake Python versi ringan
FROM python:3.9-slim

# Bikin folder kerja di dalam server
WORKDIR /app

# Copy daftar library dan install
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy semua file web lu (app.py, model, static, templates)
COPY . .

# Hugging Face secara default pakai port 7860
EXPOSE 7860

# Perintah buat nyalain server pakai Gunicorn
CMD ["gunicorn", "-b", "0.0.0.0:7860", "app:app"]