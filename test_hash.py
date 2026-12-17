from src.hashing import generate_hash, verify_hash

# Data asli
data = "Permintaan ayam sebanyak 20 kg dari RST-001"

# Membuat hash
hash_asli = generate_hash(data)

print("DATA ASLI:")
print(data)

print("\nHASH SHA-256:")
print(hash_asli)

# Menguji data asli
print("\nPENGUJIAN DATA ASLI:")
print(verify_hash(data, hash_asli))

# Mengubah data
data_ubah = "Permintaan ayam sebanyak 25 kg dari RST-001"

# Menguji data yang sudah diubah
print("\nPENGUJIAN DATA YANG DIUBAH:")
print(verify_hash(data_ubah, hash_asli))