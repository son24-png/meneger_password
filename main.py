from core.generator import generate_password
from core.analyzer import analyze_password
from core import storage as vault_storage
from core import archive as archive_core
from core import file_encryption


# Настройки генерации
settings = {
    "use_lowercase": True,
    "use_uppercase": True,
    "use_digits": True,
    "use_symbols": False
}


def generate_and_analyze(length: int, settings: dict) -> dict: 
    password = generate_password(length=length,**settings)

    analysis = analyze_password(password, generator_settings=settings)

    return {'password': password, 'analysis': analysis}

def analyze_personal_password(password: str) -> dict:
    return analyze_password(password)



#storage

def create_vault_session(master_password: str) -> VaultSession:
    return VaultSession.create(master_password)

def validate_entry(site: str, login: str, password: str) -> None:
    values = {
        "site": site,
        "login": login,
        "password": password
    }

    for field, value in values.items():
        if not isinstance(value, str):
            raise ValueError(f"{field} должен быть строкой")

        if not value.strip():
            raise ValueError(f"{field} не может быть пустым")

        if len(value.encode("utf-8")) > 65535:
            raise ValueError(f"{field} слишком длинный")

class VaultSession:

    def __init__(self, key: bytes, salt: bytes, entries: list[dict[str, str]]):
        self._key = key
        self._salt = salt
        self._entries = entries
        self._file_key = None

    @classmethod
    def open(cls, master_password: str):
        entries, salt, key = vault_storage.load_vault(master_password)

        session = cls(key, salt, entries)

        session._file_key = file_encryption.load_file_key(session)

        return session

    @classmethod
    def create(cls, master_password: str):
        entries, salt, key = vault_storage.create_vault(master_password)

        session = cls(key, salt, entries)

        session._file_key = file_encryption.create_file_key(session)

        return session

    @property
    def is_open(self) -> bool:         #Позволяет проверить состояние
        return self._key is not None

    def _check_open(self):
        if not self.is_open:
            raise RuntimeError("Хранилище закрыто")

    def get_entries(self) -> list[dict[str, str]]:          #Возвращает копию списка
        self._check_open()
        return [entry.copy() for entry in self._entries]

    def add_entry(self, site: str, login: str, password: str) -> None:  #добавляет новую запись или обновляет существующую, затем сохраняет изменения
        self._check_open()
        validate_entry(site, login, password)

        updated_entries = vault_storage.upsert_entry(
            self._entries, site, login, password
        )

        vault_storage.save_vault(updated_entries, self._key, self._salt)
        self._entries = updated_entries


    def remove_entry(self, site: str, login: str) -> None:     #удаляет запись и сохраняет изменения
        self._check_open()

        updated_entries = vault_storage.delete_entry(
            self._entries, site, login
        )

        vault_storage.save_vault(updated_entries, self._key, self._salt)
        self._entries = updated_entries


    def save(self) -> None:                        #сохраняет текущее содержимое сессии
        self._check_open()
        vault_storage.save_vault(self._entries, self._key, self._salt)

    
    def change_master_password(self, old_password: str, new_password: str):
        self._check_open()
        # Сохраняем исходные файлы для возможности отката
        vault_path = vault_storage.vault_path
        file_key_path = file_encryption.FILE_KEY_PATH

        old_vault_data = vault_path.read_bytes()
        old_file_key_data = file_key_path.read_bytes()

        try:
            # Меняем пароль основного хранилища
            entries, new_salt, new_key = (
                vault_storage.change_master_password(
                    old_password,
                    new_password
                )
            )

            # Перешифровываем ключ файлов
            file_encryption.rewrap_file_key(
                self._key,
                new_key
            )

        except Exception:
            # Если операция не завершилась, возвращаем старые данные
            vault_temp = vault_path.with_suffix(".rollback.tmp")
            key_temp = file_key_path.with_suffix(".rollback.tmp")

            try:
                vault_temp.write_bytes(old_vault_data)
                vault_temp.replace(vault_path)

                key_temp.write_bytes(old_file_key_data)
                key_temp.replace(file_key_path)
            finally:
                if vault_temp.exists():
                    vault_temp.unlink()
                if key_temp.exists():
                    key_temp.unlink()

            raise

        # Обновляем данные текущей сессии
        self._entries = entries
        self._salt = new_salt
        self._key = new_key


    def close(self) -> None:
        self._entries.clear()
        self._key = None
        self._salt = None
        self._file_key = None

    def get_encryption_key(self) -> bytes:
        self._check_open()
        return self._key

    def get_file_key(self) -> bytes:
        self._check_open()

        if self._file_key is None:
            raise RuntimeError("File encryption key is not loaded")

        return self._file_key

if __name__ == "__main__":
    settings = {
        "use_lowercase": True,
        "use_uppercase": True,
        "use_digits": True,
        "use_symbols": False
    }



#хранилище файлов

def create_archive_with_generated_password(
    file_paths: list[str],
    archive_path: str,
    length: int = 20,
    settings: dict | None = None
) -> dict:

    if settings is None:
        settings = {
            "use_lowercase": True,
            "use_uppercase": True,
            "use_digits": True,
            "use_symbols": False
        }

    result = generate_and_analyze(length, settings)

    if not result["analysis"]["valid"]:
        raise ValueError("Сгенерированный пароль не прошёл проверку")

    password = result["password"]

    archive_core.create_archive(
        file_paths,
        archive_path,
        password
    )

    return {
        "password": password,
        "analysis": result["analysis"],
        "archive_path": archive_path
    }

def encrypt_user_file(
    session: VaultSession,
    file_path: str,
    encrypted_path: str
):
    file_key = session.get_file_key()

    file_encryption.encrypt_file(
        file_path,
        encrypted_path,
        file_key
    )


def decrypt_user_file(
    session: VaultSession,
    encrypted_path: str,
    output_path: str
):
    file_key = session.get_file_key()

    file_encryption.decrypt_file(
        encrypted_path,
        output_path,
        file_key
    )
