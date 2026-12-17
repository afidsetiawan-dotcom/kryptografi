from src.encryption import generate_aes_key, encrypt_data, decrypt_data

# Data asli
pesan = "Permintaan ayam sebanyak 20 kg dari RST-001"

# Membuat kunci
key = generate_aes_key()

# Enkripsi
hasil_enkripsi = encrypt_data(pesan, key)

print("DATA ASLI:")
print(pesan)

print("\nHASIL ENKRIPSI:")
print(hasil_enkripsi)

# Dekripsi
hasil_dekripsi = decrypt_data(hasil_enkripsi, key)

print("\nHASIL DEKRIPSI:")
print(hasil_dekripsi)

# Pemeriksaan
print("\nHASIL PENGUJIAN:")
print("BERHASIL" if pesan == hasil_dekripsi else "GAGAL")
