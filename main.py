from core.generator import generate_password
from core.analyzer import analyze_password
from core import storage as vault_storage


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

    @classmethod                                   #Создаёт сессию: проверяет ключ, расшифровывает хранилище и загружает записи
    def open(cls, master_password: str):
        entries, salt, key = vault_storage.load_vault(master_password)
        return cls(key, salt, entries)

    @classmethod
    def create(cls, master_password: str):
        entries, salt, key = vault_storage.create_vault(master_password)
        return cls(key, salt, entries) 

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

    def close(self) -> None:
        self._entries.clear()
        self._key = None
        self._salt = None

if __name__ == "__main__":
    settings = {
        "use_lowercase": True,
        "use_uppercase": True,
        "use_digits": True,
        "use_symbols": False
    }

if __name__ == "__main__":
    try:
        session = VaultSession.open("my_master_password")

        print("Хранилище успешно открыто")
        print("Количество записей:", len(session.get_entries()))

        session.close()

    except FileNotFoundError:
        print("Хранилище не найдено")

    except RuntimeError as error:
        print(error)

    except ValueError as error:
        print("Ошибка:", error)
    except FileExistsError:
        print("Хранилище уже существует. Откройте его.")
