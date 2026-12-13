import secrets
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

FILE_KEY_PATH = Path("data/file_key.bin")

def encrypt_file(file_path: str, output_path: str, file_key: bytes):
    file_path = Path(file_path)
    output_path = Path(output_path)

    if not file_path.is_file():
        raise FileNotFoundError("Исходный файл не найден")

    if not isinstance(file_key, bytes) or len(file_key) != 32:
        raise ValueError("Неверный ключ шифрования")

    if file_path.resolve() == output_path.resolve():
        raise ValueError("Нельзя перезаписать исходный файл")

    if output_path.exists():
        raise FileExistsError("Зашифрованный файл уже существует")

    raw_data = file_path.read_bytes()

    nonce = secrets.token_bytes(12)

    aes = AESGCM(file_key)
    encrypted_data = aes.encrypt(nonce, raw_data, None)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(nonce + encrypted_data)



def decrypt_file(encrypted_path: str, output_path: str, file_key: bytes):
    encrypted_path = Path(encrypted_path)
    output_path = Path(output_path)

    if not encrypted_path.is_file():
        raise FileNotFoundError("Encrypted file not found")

    if not isinstance(file_key, bytes) or len(file_key) != 32:
        raise ValueError("Invalid file encryption key")

    if encrypted_path.resolve() == output_path.resolve():
        raise ValueError("Input and output paths must be different")

    if output_path.exists():
        raise FileExistsError("Output file already exists")

    file_data = encrypted_path.read_bytes()

    if len(file_data) < 28:
        raise ValueError("Encrypted file is damaged")

    nonce = file_data[:12]
    encrypted_data = file_data[12:]

    aes = AESGCM(file_key)

    try:
        raw_data = aes.decrypt(nonce, encrypted_data, None)
    except InvalidTag:
        raise ValueError("Wrong key or damaged file")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(raw_data)


def create_file_key(session) -> bytes:
    if FILE_KEY_PATH.exists():
        raise FileExistsError("Ключ файлов уже существует")

    master_key = session.get_encryption_key()

    file_key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)

    aes = AESGCM(master_key)

    encrypted_key = aes.encrypt(
        nonce,
        file_key,
        b"file-encryption-key"
    )

    file_data = nonce + encrypted_key

    FILE_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    FILE_KEY_PATH.write_bytes(file_data)

    return file_key

def load_file_key(session) -> bytes:
    if not FILE_KEY_PATH.is_file():
        raise FileNotFoundError("Ключ файлов не найден")

    file_data = FILE_KEY_PATH.read_bytes()

    if len(file_data) != 60:
        raise ValueError("Файл ключа повреждён")

    nonce = file_data[:12]
    encrypted_key = file_data[12:]

    master_key = session.get_encryption_key()

    aes = AESGCM(master_key)

    try:
        file_key = aes.decrypt(
            nonce,
            encrypted_key,
            b"file-encryption-key"
        )

    except InvalidTag:
        raise ValueError(
            "Не удалось открыть ключ файлов: неверный мастер-ключ "
            "или файл повреждён"
        )

    return file_key


def rewrap_file_key(old_master_key: bytes, new_master_key: bytes) -> None:
    if not isinstance(old_master_key, bytes) or len(old_master_key) != 32:
        raise ValueError("Некорректный старый ключ")

    if not isinstance(new_master_key, bytes) or len(new_master_key) != 32:
        raise ValueError("Некорректный новый ключ")

    if not FILE_KEY_PATH.is_file():
        raise FileNotFoundError("Ключ файлов не найден")

    file_data = FILE_KEY_PATH.read_bytes()

    if len(file_data) != 60:
        raise ValueError("Файл ключа повреждён")

    old_nonce = file_data[:12]
    encrypted_key = file_data[12:]

    # Расшифровываем существующий ключ файлов
    try:
        file_key = AESGCM(old_master_key).decrypt(
            old_nonce,
            encrypted_key,
            b"file-encryption-key"
        )
    except InvalidTag:
        raise ValueError("Не удалось расшифровать ключ файлов")

    # Шифруем тот же ключ новым ключом хранилища
    new_nonce = secrets.token_bytes(12)

    new_encrypted_key = AESGCM(new_master_key).encrypt(
        new_nonce,
        file_key,
        b"file-encryption-key"
    )

    new_file_data = new_nonce + new_encrypted_key

    temp_path = FILE_KEY_PATH.with_suffix(".tmp")

    try:
        temp_path.write_bytes(new_file_data)
        temp_path.replace(FILE_KEY_PATH)
    finally:
        if temp_path.exists():
            temp_path.unlink()
