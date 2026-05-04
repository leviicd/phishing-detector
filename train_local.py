import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
import joblib
import os

# Pastikan folder model ada
if not os.path.exists('model'):
    os.makedirs('model')

# 1. LOAD DATASET (Inilah yang tadi hilang, yang bikin 'df' not defined)
df = pd.read_csv('dataset_phishing.csv') 

# 2. PERBAIKI NAMA KOLOM TYPO DI DATASET CSV (Sesuai masalah di awal tadi)
if 'URLURL_Length' in df.columns:
    df = df.rename(columns={'URLURL_Length': 'URL_Length'})
if 'having_IPhaving_IP_Address' in df.columns:
    df = df.rename(columns={'having_IPhaving_IP_Address': 'having_IP_Address'})

# 3. PILIH FITUR YANG CUMA BISA DIEKSTRAK DI WEB
fitur_aktif = [
    'having_IP_Address', 'URL_Length', 'Shortining_Service', 'having_At_Symbol',
    'double_slash_redirecting', 'Prefix_Suffix', 'having_Sub_Domain', 
    'SSLfinal_State', 'port', 'HTTPS_token', 'Result'
]

# Potong dataset hanya pakai fitur aktif
df = df[fitur_aktif]

# 4. PISAHKAN FITUR DAN LABEL
X = df.drop('Result', axis=1)
y = df['Result']

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# 5. TRAINING MODEL
print("Sedang melatih model dengan 10 fitur akurat di laptop lokal...")
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

# 6. SIMPAN MODEL
joblib.dump(model, 'model/rf_model.pkl')
print("Selesai! Model baru berhasil dibuat di model/rf_model.pkl")