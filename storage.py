import struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from pathlib import Path
import secrets
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
import shutil

magic_b = 0x504D5631  #записывается в начало файла чтобы отличить от ненужных нам
version_b = 1

vault_path = Path('data/vault.bin')

fields = ("site", "login", "password")
MAX_VAULT_SIZE = 10 * 1024 * 1024  # 10 МБ

def generate_salt() -> bytes:
    return secrets.token_bytes(16)

def derive_key(master_password: str, salt: bytes) -> bytes:
    if not isinstance(master_password, str) or not master_password:
        raise ValueError("Мастер-пароль не должен быть пустым")

    if not isinstance(salt, bytes) or len(salt) != 16:
        raise ValueError("Соль должна содержать 16 байт")

    kdf = Scrypt(
        salt=salt,
        length=32,
        n=2**14,
        r=8,
        p=1
    )

    return kdf.derive(master_password.encode("utf-8"))

def serialize_entries(entries: list[dict[str, str]]) -> bytes:
    out = bytearray()
    # Заголовок файла
    out += struct.pack(">IHI", magic_b, version_b, len(entries))

    for entry in entries:
        if not isinstance(entry, dict) or set(entry.keys()) != set(fields):
            raise ValueError("Некорректная структура записи")
        for field in fields:
            value = entry[field]

            if not isinstance(value, str):
                raise ValueError(f"Поле {field} должно быть строкой")

            value_b = value.encode("utf-8")

            if len(value_b) > 65535:
                raise ValueError(f"Поле {field} слишком длинное")

            # Записываем длину поля и само значение
            out += struct.pack(">H", len(value_b))
            out += value_b
    if len(out) > MAX_VAULT_SIZE:
        raise ValueError("Размер хранилища превышает допустимый предел")
    return bytes(out)


def deserialize_entries(data: bytes) -> list[dict[str, str]]:
    if len(data) < 10:
        raise ValueError("Файл слишком короткий")

    magic, version, count = struct.unpack(">IHI", data[:10])

    if magic != magic_b:
        raise ValueError("Неверный формат файла")

    if version != version_b:
        raise ValueError("Неподдерживаемая версия")

    offset = 10
    entries = []

    if count > (len(data) - 10) // 6:
        raise ValueError("Некорректное количество записей")

    for _ in range(count):
        entry = {}

        for field in fields:
            if offset + 2 > len(data):
                raise ValueError("Файл обрезан")

            (field_len,) = struct.unpack(
                ">H", data[offset:offset + 2]
            )
            offset += 2

            if offset + field_len > len(data):
                raise ValueError("Файл обрезан")

            value_b = data[offset:offset + field_len]
            offset += field_len

            try:
                value = value_b.decode("utf-8")
            except UnicodeDecodeError:
                raise ValueError("Некорректные текстовые данные")

            entry[field] = value

        entries.append(entry)

    if offset != len(data):
        raise ValueError("В файле обнаружены лишние данные")

    return entries

def validate_vault_file(path: Path, key: bytes) -> bool:
    if not path.exists():
        return False

    if not isinstance(key, bytes) or len(key) != 32:
        return False

    if path.stat().st_size < 54:
        return False

    if path.stat().st_size > MAX_VAULT_SIZE + 44:
        return False

    file_data = path.read_bytes()

    if len(file_data) < 54:
        return False

    nonce = file_data[16:28]
    encrypted_data = file_data[28:]

    if len(file_data) > MAX_VAULT_SIZE + 44:
        return False

    try:
        aes = AESGCM(key)
        raw = aes.decrypt(nonce, encrypted_data, None)
        deserialize_entries(raw)

    except (InvalidTag, ValueError):
        return False

    return True

def save_vault(entries, key: bytes, salt: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("Некорректный ключ шифрования")

    if not isinstance(salt, bytes) or len(salt) != 16:
        raise ValueError("Некорректная соль")

    raw = serialize_entries(entries)

    nonce = secrets.token_bytes(12)
    aes = AESGCM(key)
    encrypted_data = aes.encrypt(nonce, raw, None)

    file_data = salt + nonce + encrypted_data

    vault_path.parent.mkdir(parents=True, exist_ok=True)
    backup_path = vault_path.with_name("vault_backup.bin")

    if vault_path.exists():
        if validate_vault_file(vault_path, key):
            shutil.copy2(vault_path, backup_path)
    temp_path = vault_path.with_suffix(".tmp")
    try:
        temp_path.write_bytes(file_data)
        temp_path.replace(vault_path)
    finally:
        if temp_path.exists():
            temp_path.unlink()

def load_vault(master_password: str) -> tuple[list[dict[str, str]], bytes, bytes]:
    if not isinstance(master_password, str) or not master_password:
        raise ValueError("Мастер-пароль не должен быть пустым")

    if not vault_path.exists():
        raise FileNotFoundError("Хранилище не найдено")

    file_data = vault_path.read_bytes()
    if len(file_data) > MAX_VAULT_SIZE + 28 + 16:
        raise ValueError("Размер файла хранилища превышает допустимый предел")

    # Минимум: 16 байт соли + 12 байт nonce + 16 байт тега + 10-байтовый заголовок
    if len(file_data) < 54:
        raise ValueError("Файл хранилища повреждён")

    salt = file_data[:16]
    nonce = file_data[16:28]
    encrypted_data = file_data[28:]

    key = derive_key(master_password, salt)

    try:
        aes = AESGCM(key)
        raw = aes.decrypt(nonce, encrypted_data, None)

    except InvalidTag:
        raise RuntimeError(
            "Не удалось открыть хранилище: неверный мастер-пароль "
            "или данные повреждены"
        )

    entries = deserialize_entries(raw)

    return entries, salt, key 

def change_master_password(old_password: str, new_password: str) -> tuple[list[dict[str, str]], bytes, bytes]:

    if not isinstance(new_password, str) or not new_password:
        raise ValueError("Новый мастер-пароль не должен быть пустым")

    # Открываем хранилище старым паролем
    entries, old_salt, old_key = load_vault(old_password)

    # Создаём новую соль и новый ключ
    new_salt = generate_salt()
    new_key = derive_key(new_password, new_salt)

    # Сохраняем записи с новым ключом
    save_vault(entries, new_key, new_salt)

    return entries, new_salt, new_key

def create_vault(master_password: str) -> tuple[list[dict[str, str]], bytes, bytes]:
    if vault_path.exists():
        raise FileExistsError("Хранилище уже существует")
    salt = generate_salt()
    key = derive_key(master_password, salt)

    entries = []
    save_vault(entries, key, salt)

    return entries, salt, key


def restore_vault(master_password: str) -> None:
    backup_path = vault_path.with_name("vault_backup.bin")

    if not backup_path.exists():
        raise FileNotFoundError("Резервная копия не найдена")

    file_data = backup_path.read_bytes()

    if len(file_data) < 54:
        raise ValueError("Резервная копия повреждена")

    salt = file_data[:16]
    key = derive_key(master_password, salt)

    if not validate_vault_file(backup_path, key):
        raise ValueError("Резервная копия повреждена или пароль неверный")

    vault_path.parent.mkdir(parents=True, exist_ok=True)

    temp_path = vault_path.with_suffix(".restore.tmp")

    try:
        shutil.copy2(backup_path, temp_path)
        temp_path.replace(vault_path)
    finally:
        if temp_path.exists():
            temp_path.unlink()

def upsert_entry(entries: list[dict[str, str]], site: str, login: str, password: str) -> list[dict[str, str]]:
    result = [entry.copy() for entry in entries]

    for i, entry in enumerate(result):
        if entry["site"] == site and entry["login"] == login:
            result[i] = {
                "site": site,
                "login": login,
                "password": password
            }
            return result

    result.append({
        "site": site,
        "login": login,
        "password": password
    })

    return result


def delete_entry(entries: list[dict[str, str]], site: str, login: str) -> list[dict[str, str]]:
    return [
        entry.copy()
        for entry in entries
        if not (entry["site"] == site and entry["login"] == login)
    ]
