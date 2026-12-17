import json
import base64

from src.encryption import (
    generate_aes_key,
    encrypt_data,
    decrypt_data
)

from src.hashing import (
    generate_hash,
    verify_hash
)

from src.digital_signature import (
    generate_rsa_keys,
    sign_data,
    verify_signature
)


# =====================================
# 1. DATA PERMINTAAN DARI CABANG
# =====================================

data_permintaan = {
    "id_permintaan": "RST-001",
    "tanggal": "28-10-2026",
    "bahan": "Ayam",
    "jumlah": "20 kg",
    "tujuan": "Dapur Pusat"
}

# Mengubah dictionary menjadi teks JSON yang konsisten
data_asli = json.dumps(
    data_permintaan,
    ensure_ascii=False,
    sort_keys=True,
    separators=(",", ":")
)

print("DATA PERMINTAAN:")
print(data_asli)


# =====================================
# 2. MEMBUAT KUNCI
# =====================================

aes_key = generate_aes_key()

private_key, public_key = generate_rsa_keys()


# =====================================
# 3. SHA-256
# =====================================

hash_asli = generate_hash(data_asli)


# =====================================
# 4. RSA DIGITAL SIGNATURE
# =====================================

signature = sign_data(data_asli, private_key)

signature_base64 = base64.b64encode(
    signature
).decode("utf-8")


# =====================================
# 5. ENKRIPSI AES
# =====================================

hasil_enkripsi = encrypt_data(data_asli, aes_key)


# =====================================
# 6. MEMBUAT PAKET PENGIRIMAN
# =====================================

paket = {
    "encrypted_data": hasil_enkripsi,
    "hash": hash_asli,
    "signature": signature_base64
}

print("\nPAKET PENGIRIMAN:")
print(json.dumps(paket, indent=4))


# =====================================
# 7. PROSES PENERIMAAN DI DAPUR PUSAT
# =====================================

print("\n=== PROSES PENERIMAAN ===")

data_diterima = decrypt_data(
    paket["encrypted_data"],
    aes_key
)

signature_diterima = base64.b64decode(
    paket["signature"]
)

# Verifikasi tanda tangan RSA
status_signature = verify_signature(
    data_diterima,
    signature_diterima,
    public_key
)

# Pemeriksaan hash SHA-256
status_hash = verify_hash(
    data_diterima,
    paket["hash"]
)

print("Verifikasi RSA:", status_signature)
print("Verifikasi SHA-256:", status_hash)

print("\nDATA HASIL DEKRIPSI:")
print(data_diterima)


# =====================================
# 8. PENGUJIAN DATA YANG DIUBAH
# =====================================

print("\n=== PENGUJIAN PERUBAHAN DATA ===")

data_ubah = data_diterima.replace("20 kg", "25 kg")

status_ubah = verify_signature(
    data_ubah,
    signature_diterima,
    public_key
)

hash_ubah = verify_hash(
    data_ubah,
    paket["hash"]
)

print("Verifikasi RSA setelah data diubah:", status_ubah)
print("Verifikasi SHA-256 setelah data diubah:", hash_ubah)