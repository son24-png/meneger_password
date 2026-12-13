from pathlib import Path, PurePosixPath
import pyzipper
from cryptography.exceptions import InvalidTag

def create_archive(file_paths: list[str], archive_path: str, password: str) -> None:
    if not file_paths:
        raise ValueError("Не выбраны файлы")

    if not password:
        raise ValueError("Пароль не должен быть пустым")

    archive_path = Path(archive_path)

    with pyzipper.AESZipFile(
        archive_path,
        "w",
        compression=pyzipper.ZIP_DEFLATED,
        encryption=pyzipper.WZ_AES
    ) as archive:

        archive.setpassword(password.encode("utf-8"))

        for file_path in file_paths:
            file_path = Path(file_path)

            if not file_path.is_file():
                raise FileNotFoundError(
                    f"Файл не найден: {file_path}"
                )

            archive.write(
                file_path,
                arcname=file_path.name
            )

def validate_archive(archive) -> None:
    for name in archive.namelist():
        path = PurePosixPath(name)

        if path.is_absolute() or ".." in path.parts:
            raise ValueError(
                "Архив содержит небезопасные пути"
            )

        if len(path.parts[0]) >= 2 and path.parts[0][1] == ":":
            raise ValueError("Архив содержит недопустимый путь")

def extract_archive(archive_path: str, output_dir: str, password: str) -> None:
    if not password:
        raise ValueError("Пароль не должен быть пустым")

    archive_path = Path(archive_path)
    output_dir = Path(output_dir)

    if not archive_path.is_file():
        raise FileNotFoundError("Архив не найден")

    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        with pyzipper.AESZipFile(archive_path, "r") as archive:
            validate_archive(archive)

            archive.extractall(
                path=output_dir,
                pwd=password.encode("utf-8")
            )

    except RuntimeError:
        raise ValueError("Неверный пароль или ошибка расшифровки")

    except pyzipper.BadZipFile:
        raise ValueError("Архив повреждён или имеет неверный формат")