from src.digital_signature import (
    generate_rsa_keys,
    sign_data,
    verify_signature
)

# Data permintaan
data = "Permintaan ayam sebanyak 20 kg dari RST-001"

# Membuat pasangan kunci
private_key, public_key = generate_rsa_keys()

# Membuat tanda tangan digital
signature = sign_data(data, private_key)

print("TANDA TANGAN DIGITAL BERHASIL DIBUAT")

# Menguji data asli
hasil_asli = verify_signature(
    data,
    signature,
    public_key
)

print("\nVERIFIKASI DATA ASLI:")
print(hasil_asli)

# Mengubah data
data_ubah = "Permintaan ayam sebanyak 25 kg dari RST-001"

# Menguji data yang diubah
hasil_ubah = verify_signature(
    data_ubah,
    signature,
    public_key
)

print("\nVERIFIKASI DATA YANG DIUBAH:")
print(hasil_ubah)