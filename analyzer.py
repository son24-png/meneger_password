from zxcvbn import zxcvbn
from pathlib import Path
from itertools import combinations
import math

def calculate_search_space(length: int, generator_settings: dict):
    if not isinstance(length, int) or isinstance(length, bool) or length <= 0:
        raise ValueError("Длина пароля должна быть положительным целым числом")

    if not isinstance(generator_settings, dict):
        raise ValueError("Настройки должны быть словарём")
    
    required_keys = [
    "use_lowercase",
    "use_uppercase",
    "use_digits",
    "use_symbols"
    ]

    for key in required_keys:
        if key not in generator_settings:
            raise ValueError(f"Отсутствует настройка: {key}")

        if not isinstance(generator_settings[key], bool):
            raise ValueError(f"Настройка {key} должна иметь значение True или False")
    
    groups = []

    if generator_settings["use_lowercase"]:
        groups.append(26)

    if generator_settings["use_uppercase"]:
        groups.append(26)

    if generator_settings["use_digits"]:
        groups.append(10)

    if generator_settings["use_symbols"]:
        groups.append(32)
    
    if not groups:
        raise ValueError("Выберите хотя бы одну категорию символов")

    N = sum(groups)
    total = N ** length 

    for r in range(1, len(groups) + 1):
        for subset in combinations(groups, r):
            remaining = N - sum(subset)

            if r % 2 == 1:
                total -= remaining ** length
            else:
                total += remaining ** length

    return total

def calculate_search_space_bits(length: int, generator_settings: dict) -> float:
    search_space = calculate_search_space(length, generator_settings)
    return math.log2(search_space)


#10k-most-common.txt
def load_blocklist(path=None):
    if path is None:
        path = Path(__file__).resolve().parent / "10k-most-common.txt"

    if not path.exists():
        return None

    with open(path, encoding="utf-8") as file:
        return {
            line.strip().lower()
            for line in file
            if line.strip()
        }

BLOCKLIST = load_blocklist()

def detect_weak_patterns(password: str) -> list[str]:
    reasons = []
    normalized = password.casefold()

    # Проверка на повторение одного символа
    if len(set(normalized)) == 1:
        reasons.append("Пароль состоит из повторяющегося символа")
        return reasons

    # Проверка на повторение короткого шаблона
    max_period = min(8, len(normalized) // 2)

    for period in range(1, max_period + 1):
        if all(
            normalized[i] == normalized[i % period]
            for i in range(period, len(normalized))):
            reasons.append(f"Пароль содержит повторяющийся шаблон " f"«{password[:period]}»")
            break

    # Проверка повторяющихся блоков внутри пароля
# Проверка повторяющихся блоков внутри пароля
    found = False

    for period in range(2, 9):
        for start in range(len(normalized) - period * 2 + 1):
            fragment = normalized[start:start + period]
            next_fragment = normalized[start + period:start + period * 2]

            if fragment == next_fragment:
                reasons.append(f"Обнаружен повторяющийся блок: «{fragment}»")
                found = True
                break

        if found:
            break

    for i in range(len(normalized) - 3):
        fragment = normalized[i:i + 4]

        if len(set(fragment)) == 1:
            reasons.append(f"Обнаружено повторение символа: {fragment}")

    return reasons

def detect_sequences(password: str) -> list[str]:
    reasons = []

    sequences = [
        "0123456789",
        "9876543210",
        "abcdefghijklmnopqrstuvwxyz",
        "zyxwvutsrqponmlkjihgfedcba"
    ]

    keyboard_patterns = [
    "qwerty",
    "asdfgh",
    "zxcvbn",
    "йцукен",
    "фывапр",
    "ячсмить"
    ]

    normalized = password.casefold()

    for sequence in sequences:
        for i in range(len(sequence) - 3):
            fragment = sequence[i:i + 4]

            if fragment in normalized:
                reasons.append(
                    f"Обнаружена последовательность: {fragment}"
                )
    for pattern in keyboard_patterns:
        if pattern in normalized:
            reasons.append(
                f"Обнаружен клавиатурный шаблон: {pattern}"
            )

    return reasons

def humanize_time(seconds: float) -> str:  #человекочитаемое время
    if seconds < 1:
        return "мгновенно"
    if seconds < 60:
        return f"{seconds:.1f} секунд"
    if seconds < 3600:
        return f"{seconds / 60:.1f} минут"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} часов"
    if seconds < 31_536_000:
        return f"{seconds / 86400:.1f} дней"
    years = seconds / 31_536_000
    if years < 1000:
        return f"{years:.1f} лет"
    if years < 1_000_000:
        return f"{years / 1000:.1f} тысяч лет"
    return f"{years / 1_000_000:.1f} миллионов лет"

def analyze_password(password: str, generator_settings: dict |None=None) -> dict:
    if not isinstance(password, str):
        raise TypeError('Пароль должен быть строкой')
    if not password:
        raise ValueError('Введите пароль')
    result = zxcvbn(password)
    zxcvbn_score = result['score']
    crack_time = result['crack_times_seconds']['offline_slow_hashing_1e4_per_second']
    crack_time_display = humanize_time(crack_time)
    reasons = []
    length = len(password)
    pattern_reasons = detect_weak_patterns(password)
    reasons.extend(pattern_reasons)
    effective_score = 0 if pattern_reasons else zxcvbn_score
    sequence_reasons = detect_sequences(password)
    reasons.extend(sequence_reasons)
    if length < 16:
        reasons.append(f'длина {length} < 16')
    elif length > 64:
        reasons.append(f'длина {length} > 64')
        
    if BLOCKLIST is None:
        is_blocklisted = None
    else:
        is_blocklisted = password.lower() in BLOCKLIST
        if is_blocklisted:
            reasons.append("Найден в BLOCKLIST")

    if effective_score == 0:
        verdict = 'Очень слабый'
        percent = 0
    elif effective_score == 1:
        verdict = 'Слабый'
        percent = 25
    elif effective_score == 2:
        verdict = 'Средний'
        percent = 50
    elif effective_score == 3:
        verdict = 'Сильный'
        percent = 75
    else:
        verdict = 'Очень сильный'
        percent = 100

    if generator_settings is not None:
        search_space = calculate_search_space(len(password), generator_settings)
        search_space_bits = math.log2(search_space)
    else:
        search_space = None
        search_space_bits = None

    if effective_score <= 1 and not pattern_reasons:
        reasons.append("Оценка криптостойкости слишком низкая")

    effective_score = 0 if pattern_reasons or sequence_reasons else zxcvbn_score

    valid = len(reasons) == 0

    return {
        'valid': valid,
        'verdict': verdict,
        'details': {
        'length': len(password),
        'percent': percent,
        'crack_time': crack_time_display,
        'is_blocklisted': is_blocklisted,
        'search_space': search_space,  #кол-во вариантов
        'search_space_bits': search_space_bits #кол-во вариантов в битах "Размер пространства поиска (бит)"
            },
        'reasons': reasons
        }
