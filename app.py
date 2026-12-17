from src.data_manager import save_package, list_packages, load_package
from src.key_manager import load_or_create_keys, save_keys
from cryptography.exceptions import InvalidTag

import json
import base64
import streamlit as st
import re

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
# KONFIGURASI APLIKASI
# =====================================

st.set_page_config(
    page_title="Secure Data Exchange",
    page_icon="🔐",
    layout="wide"
)

st.title("🔐 Secure Data Exchange")
st.caption("Sistem Pengiriman Permintaan Bahan Baku Restoran")


# =====================================
# INISIALISASI KUNCI
# =====================================

if "aes_key" not in st.session_state:
    aes_key, private_key, public_key = load_or_create_keys()

    st.session_state.aes_key = aes_key
    st.session_state.rsa_keys = (
        private_key,
        public_key
    )

private_key, public_key = st.session_state.rsa_keys

# Memastikan kunci sesi tersimpan di folder keys
save_keys(
    st.session_state.aes_key,
    private_key
)


# =====================================
# NAVIGASI
# =====================================

menu = st.sidebar.radio(
    "Navigasi",
    [
    "Dashboard",
    "Buat Permintaan",
    "Penerimaan Data",
    "Pengujian Keamanan",
    "Riwayat Permintaan"
    ]
)


# =====================================
# INISIALISASI SESSION STATE
# =====================================

if "paket" not in st.session_state:
    st.session_state.paket = None

if "data_asli" not in st.session_state:
    st.session_state.data_asli = None


# =====================================
# HALAMAN DASHBOARD
# =====================================

if menu == "Dashboard":

    st.header("Dashboard Sistem")

    col1, col2, col3 = st.columns(3)

    col1.metric("Algoritma", "3")
    col2.metric("Enkripsi", "AES-256-GCM")
    col3.metric("Tanda Tangan", "RSA-2048")

    st.divider()

    st.subheader("Informasi Sistem")

    st.write("""
    Aplikasi ini digunakan untuk mengamankan pengiriman
    permintaan bahan baku dari cabang restoran ke dapur pusat.

    Teknologi keamanan yang digunakan:
    - AES-256-GCM untuk enkripsi data.
    - SHA-256 untuk pemeriksaan hash.
    - RSA Digital Signature untuk verifikasi tanda tangan.
    """)

    st.info(
        "Pengirim: Cabang Restoran (Alice) | "
        "Penerima: Dapur Pusat (Bob)"
    )


# =====================================
# HALAMAN BUAT PERMINTAAN
# =====================================


elif menu == "Buat Permintaan":

    st.header("Buat Permintaan Bahan Baku")
    st.caption("Halaman Pengirim — Alice")

    # Identitas pengirim dan penerima
    col1, col2 = st.columns(2)

    with col1:
        st.info(
            "**PENGIRIM (ALICE)**\n\n"
            "Cabang Restoran"
        )

    with col2:
        st.success(
            "**PENERIMA (BOB)**\n\n"
            "Dapur Pusat"
        )

    st.divider()

    with st.form("form_permintaan"):

        st.subheader("Formulir Permintaan")

        id_permintaan = st.text_input(
            "ID Permintaan",
            value="RST-001"
        )

        tanggal = st.date_input("Tanggal Permintaan")

        bahan = st.text_input(
            "Nama Bahan",
            value="Ayam"
        )

        jumlah = st.text_input(
            "Jumlah",
            value="20 kg"
        )

        tujuan = st.text_input(
            "Tujuan",
            value="Dapur Pusat"
        )

        submit = st.form_submit_button(
            "Buat dan Enkripsi Permintaan"
        )

    if submit:

        if not all([
            id_permintaan.strip(),
            bahan.strip(),
            jumlah.strip(),
            tujuan.strip()
        ]):
            st.error("Semua kolom harus diisi.")

        else:

            data = {
                "id_permintaan": id_permintaan.strip(),
                "tanggal": tanggal.strftime("%d-%m-%Y"),
                "bahan": bahan.strip(),
                "jumlah": jumlah.strip(),
                "tujuan": tujuan.strip()
            }

            data_asli = json.dumps(
                data,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":")
            )

            # SHA-256
            hash_asli = generate_hash(data_asli)

            # RSA Digital Signature
            signature = sign_data(
                data_asli,
                private_key
            )

            # AES-256-GCM
            hasil_enkripsi = encrypt_data(
                data_asli,
                st.session_state.aes_key
            )

            # Paket pengiriman
            paket = {
                "encrypted_data": hasil_enkripsi,
                "hash": hash_asli,
                "signature": base64.b64encode(
                    signature
                ).decode("utf-8")
            }

            st.session_state.data_asli = data_asli
            st.session_state.paket = paket

            # Simpan paket satu kali
            file_path = save_package(paket)

            st.success(
                "Permintaan berhasil dibuat dan dienkripsi!"
            )

            st.caption(
                f"Lokasi penyimpanan: {file_path}"
            )

            st.divider()

            st.subheader("Data Permintaan")
            st.json(data)

            st.subheader("Hasil Enkripsi AES-256-GCM")
            st.code(
                hasil_enkripsi["ciphertext"],
                language="text"
            )

            st.subheader("Hash SHA-256")
            st.code(hash_asli)

            st.success(
                "Tanda tangan digital RSA berhasil dibuat."
            )

            st.info(
                "Paket siap dikirim dari Cabang Restoran "
                "(Alice) ke Dapur Pusat (Bob)."
            )


# =====================================
# HALAMAN PENERIMAAN DATA
# =====================================


elif menu == "Penerimaan Data":

    st.header("Penerimaan Data - Dapur Pusat")
    st.caption("Halaman Penerima — Bob")

    # Identitas pengirim dan penerima
    col1, col2 = st.columns(2)

    with col1:
        st.info(
            "**PENGIRIM (ALICE)**\n\n"
            "Cabang Restoran"
        )

    with col2:
        st.success(
            "**PENERIMA (BOB)**\n\n"
            "Dapur Pusat"
        )

    st.divider()

    if st.session_state.paket is None:

        st.warning(
            "Belum ada paket pengiriman. "
            "Pengirim (Alice) harus membuat permintaan terlebih dahulu."
        )

    else:

        st.subheader("Paket Pengiriman dari Alice")

        st.json(st.session_state.paket)

        st.caption(
            "Paket berisi data terenkripsi AES-256-GCM, "
            "hash SHA-256, dan tanda tangan digital RSA."
        )

        if st.button("Terima dan Verifikasi Data"):

            try:

                paket = st.session_state.paket

                # Dekripsi AES
                data_diterima = decrypt_data(
                    paket["encrypted_data"],
                    st.session_state.aes_key
                )

                # AES asli berhasil didekripsi
                status_aes_asli = True

                # Menguji manipulasi ciphertext AES
                encrypted_ubah = paket["encrypted_data"].copy()

                ciphertext_bytes = base64.b64decode(
                    encrypted_ubah["ciphertext"]
                )

                ciphertext_ubah = bytearray(ciphertext_bytes)
                ciphertext_ubah[0] ^= 1

                encrypted_ubah["ciphertext"] = base64.b64encode(
                    bytes(ciphertext_ubah)
                ).decode("utf-8")

                try:
                    decrypt_data(
                        encrypted_ubah,
                        st.session_state.aes_key
                    )
                    status_aes_ubah = True

                except InvalidTag:
                    status_aes_ubah = False

                # Verifikasi RSA
                signature = base64.b64decode(
                    paket["signature"]
                )

                status_rsa = verify_signature(
                    data_diterima,
                    signature,
                    public_key
                )

                # Verifikasi SHA-256
                status_hash = verify_hash(
                    data_diterima,
                    paket["hash"]
                )

                st.divider()
                st.subheader("Hasil Verifikasi Keamanan")

                col1, col2 = st.columns(2)

                col1.metric(
                    "RSA Digital Signature",
                    "VALID" if status_rsa else "INVALID"
                )

                col2.metric(
                    "SHA-256",
                    "VALID" if status_hash else "INVALID"
                )

                if status_rsa and status_hash:

                    st.success(
                        "BERHASIL! Data diterima dan lolos "
                        "verifikasi keamanan."
                    )

                    st.subheader("Data Hasil Dekripsi")

                    st.json(json.loads(data_diterima))

                    st.success(
                        "Dapur Pusat (Bob) berhasil menerima "
                        "permintaan dari Cabang Restoran (Alice)."
                    )

                else:

                    st.error(
                        "DITOLAK! Data tidak lolos pemeriksaan keamanan."
                    )

                    st.warning(
                        "Data tidak ditampilkan karena integritas "
                        "atau tanda tangan digital tidak valid."
                    )

            except Exception as e:

                st.error(
                    "Proses penerimaan gagal. "
                    "Data mungkin rusak atau kunci tidak sesuai."
                )

                st.caption(f"Detail kesalahan: {e}")


# =====================================
# HALAMAN PENGUJIAN KEAMANAN
# =====================================

elif menu == "Pengujian Keamanan":

    st.header("Pengujian Keamanan")

    if st.session_state.paket is None:

        st.warning(
            "Buat permintaan terlebih dahulu sebelum melakukan pengujian."
        )

    else:

        if st.button(
            "Jalankan Pengujian Manipulasi",
            type="primary"
        ):

            paket = st.session_state.paket

            # Mengambil data dan tanda tangan
            data_diterima = decrypt_data(
                paket["encrypted_data"],
                st.session_state.aes_key
            )
            status_aes_asli = True

            encrypted_ubah = paket["encrypted_data"].copy()
            ciphertext_bytes = base64.b64decode(
                encrypted_ubah["ciphertext"]
            )
            ciphertext_ubah = bytearray(ciphertext_bytes)
            ciphertext_ubah[0] ^= 1
            encrypted_ubah["ciphertext"] = base64.b64encode(
                bytes(ciphertext_ubah)
            ).decode("utf-8")

            try:
                decrypt_data(
                    encrypted_ubah,
                    st.session_state.aes_key
                )
                status_aes_ubah = True
            except InvalidTag:
                status_aes_ubah = False

            signature = base64.b64decode(
                paket["signature"]
            )

            # Mengubah data permintaan
            data_asli_obj = json.loads(data_diterima)
            data_ubah_obj = data_asli_obj.copy()

            data_ubah_obj["jumlah"] = str(int(re.search(r"\d+", str(data_asli_obj["jumlah"])).group()) + 1) + " kg"

            data_ubah = json.dumps(
                data_ubah_obj,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":")
            )

            # Verifikasi data asli
            status_rsa_asli = verify_signature(
                data_diterima,
                signature,
                public_key
            )

            status_hash_asli = verify_hash(
                data_diterima,
                paket["hash"]
            )

            # Verifikasi data yang diubah
            status_rsa_ubah = verify_signature(
                data_ubah,
                signature,
                public_key
            )

            status_hash_ubah = verify_hash(
                data_ubah,
                paket["hash"]
            )

            # Mengubah tanda tangan digital
            signature_ubah = bytearray(signature)
            signature_ubah[0] ^= 1

            status_signature_ubah = verify_signature(
                data_diterima,
                bytes(signature_ubah),
                public_key
            )

            # Menampilkan perbandingan data
            st.divider()
            st.subheader("Perbandingan Data")

            col1, col2 = st.columns(2)

            with col1:
                st.success("DATA ASLI")
                st.json(data_asli_obj)

            with col2:
                st.error("DATA SETELAH DIMODIFIKASI")
                st.json(data_ubah_obj)

            # Hasil pengujian
            st.divider()
            st.subheader("Hasil Pengujian Keamanan")

            col1, col2 = st.columns(2)

            with col1:
                st.write("Data asli")
                st.metric(
                    "AES-256-GCM",
                    "VALID" if status_aes_asli else "INVALID"
             )
                st.metric(
                    "RSA Signature",
                    "VALID" if status_rsa_asli else "INVALID"
                )
                st.metric(
                    "SHA-256",
                    "VALID" if status_hash_asli else "INVALID"
                )

            with col2:
                st.write("Data dimodifikasi")
                st.metric(
                   "AES-256-GCM (Ciphertext)",
                   "VALID" if status_aes_ubah else "INVALID"
                )
                st.metric(
                    "RSA Signature",
                    "VALID" if status_rsa_ubah else "INVALID"
                )
                st.metric(
                    "SHA-256",
                    "VALID" if status_hash_ubah else "INVALID"
                )

            # Hash
            st.divider()
            st.subheader("Perbandingan Hash SHA-256")

            st.caption("Hash data asli")
            st.code(paket["hash"])

            st.caption("Hash data yang dimodifikasi")
            st.code(generate_hash(data_ubah))

            # Pengujian tanda tangan
            st.divider()
            st.subheader("Pengujian Manipulasi Digital Signature")

            col1, col2 = st.columns(2)

            with col1:
                st.success("Tanda tangan asli: VALID")

            with col2:
                st.error(
                    "Tanda tangan dimodifikasi: "
                    + ("VALID" if status_signature_ubah else "INVALID")
                )

            # Kesimpulan
            if (
                status_aes_asli
                and not status_aes_ubah
                and status_rsa_asli
                and status_hash_asli
                and not status_rsa_ubah
                and not status_hash_ubah
                and not status_signature_ubah
                ):

                st.success(
                    "PENGUJIAN BERHASIL! "
                    "Sistem berhasil mendeteksi manipulasi data "
                    "dan tanda tangan digital."
                )

            else:

                st.error(
                    "Pengujian tidak sesuai hasil yang diharapkan."
                )


elif menu == "Riwayat Permintaan":

    st.header("Riwayat Permintaan Bahan Baku")

    daftar_paket = list_packages()

    if not daftar_paket:
        st.info("Belum ada riwayat permintaan.")

    else:
        st.write(
            f"Total paket tersimpan: {len(daftar_paket)}"
        )

        for file_path in daftar_paket:

            with st.expander(file_path.name):

                paket = load_package(file_path.name)

                st.json(paket)

                st.download_button(
                    label="Download Paket JSON",
                    data=json.dumps(
                        paket,
                        indent=4,
                        ensure_ascii=False
                    ),
                    file_name=file_path.name,
                    mime="application/json",
                    key=file_path.name
                )
